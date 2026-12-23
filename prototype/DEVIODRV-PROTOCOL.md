# AIM DevIoDrv async protocol - implementation spec for the OWC Rust server

Quelle: Arsenal Image Mounter Quellen (AGPLv3), lokal gespiegelt in `phase1/aim-ref/`
(gitignored). Massgeblich: `DevioDrvService.cs` (der eigentliche User-Mode-Server,
Port-Vorlage), `irpfwd.cpp` + `dispatch.cpp` (Treiberseite), `imdproxy.h`/`deviodrv.h`
(Structs/IOCTLs). Stand 20.12.2026.

Ziel: Ein User-Mode-Server in Rust, der eine virtuelle Disk fuer den AIM-phdskmnt-
Miniport bereitstellt, IO asynchron ueber `deviodrv.sys` austauscht und die Bloecke
aus der OWC-Cache-Engine serviert - lokal, ohne iSCSI/TCP.

## 1. Transport-Grundlage

- Steuer-Device: `\\.\DevIoDrv` (Basis), benannte Kommunikationsinstanz:
  `\\?\DevIoDrv\{ObjectName}` mit zufaelligem GUID-String als ObjectName.
- Server oeffnet: `CreateFileW(\\?\DevIoDrv\{ObjectName}, GENERIC_READ|GENERIC_WRITE,
  FILE_SHARE_READ|FILE_SHARE_WRITE, NULL, CREATE_NEW, FILE_FLAG_OVERLAPPED, NULL)`.
  `CREATE_NEW` -> Treiber FILE_CREATE -> legt Server-Ende + `OBJECT_CONTEXT` an.
  Der phdskmnt-Miniport oeffnet spaeter denselben Namen (FILE_OPEN) als Client-Ende.
- Zwei IOCTLs (beide METHOD_OUT_DIRECT, FILE_READ_ACCESS|FILE_WRITE_ACCESS,
  FILE_DEVICE_IMDISK=0x8372):
  - `IOCTL_DEVIODRV_LOCK_MEMORY`  = CTL_CODE(0x8372, 0x8D1, METHOD_OUT_DIRECT, RW)
  - `IOCTL_DEVIODRV_EXCHANGE_IO`  = CTL_CODE(0x8372, 0x8D0, METHOD_OUT_DIRECT, RW)
  (C#-berechnet: `((0x8372)<<16)|((0x1|0x2)<<14)|(opcode<<2)|2`.)

## 2. Der gelockte Austausch-Puffer

- Der Server alloziert einen stabilen, seitenausgerichteten Speicherblock (mmap/
  VirtualAlloc; MemoryMappedFile im C#-Code, aber jeder stabile User-Adressraum
  reicht, da METHOD_OUT_DIRECT eine MDL ueber die User-Adresse baut).
- `id` = Basisadresse dieses Blocks (u64/Pointer). Dieser Pointer ist zugleich
  Input- und Output-Puffer-Zeiger in beiden IOCTLs.
- Initialgroesse `DefaultInitialBufferSize = 64 KiB + 4096` (= 69632). Bei
  `ERROR_INSUFFICIENT_BUFFER` Groesse verdoppeln, neuen Block, LOCK_MEMORY erneut.
- LOCK_MEMORY (einmalig pro Puffer, haelt den Puffer fuer die ganze Session):
  `DeviceIoControl(h, LOCK_MEMORY, inBuf=id, inLen=8, outBuf=id, outLen=bufferSize,
   overlapped)`. Der Treiber MDL-mappt den Block (`MmGetSystemAddressForMdlSafe`),
  haengt den IRP in `ServerMemoryIrpList` und gibt **STATUS_PENDING** zurueck
  (bleibt bis Session-Ende pending; Completion erst beim Shutdown/Cancel).
  Mindestgroesse IMDPROXY_HEADER_SIZE (4096).

## 3. Puffer-Layout (fuer jede Runde identisch)

```
Offset 0      IMDPROXY_DEVIODRV_BUFFER_HEADER { u64 request_code; u64 io_tag; u64 flags; }  (24 B)
Offset 24     op-spezifisches Request-/Response-Struct (headerOffset = sizeof header = 24)
Offset 4096   Payload (READ-Daten, WRITE-Daten, UNMAP/ZERO-Ranges)   (IMDPROXY_HEADER_SIZE)
```

- `headerOffset = 24`. Der Server liest den **Opcode zum Dispatch bei Offset 24**
  (dem request_code-Feld des Op-Structs), NICHT bei Offset 0.
- `io_tag` (Offset 8) wird vom Treiber gesetzt und muss vom Server **unveraendert**
  gelassen werden (routet die Response zum richtigen Client-IRP). io_tag==0 =
  Poll/INFO/CLOSE ohne zugeordneten Client-IRP.
- maxTransferSize pro IO = bufferSize - 4096 (bei 64 KiB-Puffer also 64 KiB Payload).

## 4. Opcodes (IMDPROXY_REQ, request_code bei Offset 24)

NULL=0, INFO=1, READ=2, WRITE=3, CONNECT=4, CLOSE=5, UNMAP=6, ZERO=7, SCSI=8, SHARED=9.

Op-Structs (alle Felder u64, liegen ab Offset 24):
- INFO_RESP:   { file_size@24, req_alignment@32 (=SectorSize), flags@40 }
- READ_REQ:    { request_code@24, offset@32, length@40 }  -> Daten bei 4096
  READ_RESP:   { errorno@24, length@32 }
- WRITE_REQ:   { request_code@24, offset@32, length@40 }  Daten bei 4096
  WRITE_RESP:  { errorno@24, length@32 }
- UNMAP/ZERO_REQ: { request_code@24, length@32 } length = Bytes an
  DEVICE_DATA_SET_RANGE[] (je { LONGLONG off; ULONGLONG len }, 16 B) ab Offset 4096.
  UNMAP/ZERO_RESP: { errorno@24 }
- errorno: 0 = ok, !=0 = Fehler (C#: 1). Bei unbekanntem Opcode ERROR_INVALID_FUNCTION
  ins request_code-Feld bei 24 schreiben.
- INFO.flags: RO(0x01) | SUPPORTS_UNMAP(0x02) | SUPPORTS_ZERO(0x04) |
  SUPPORTS_SCSI(0x08) | SUPPORTS_SHARED(0x10) | KEEP_OPEN(0x20).

## 5. Ablauf / Zustandsmaschine (pro Exchange-Task)

1. Puffer allozieren, `id` = Basis. LOCK_MEMORY -> STATUS_PENDING erwarten.
2. Erster Durchlauf des *ersten* Tasks: `request_code@0 = INFO`, INFO_RESP@24 schreiben
   (file_size, SectorSize, flags). Weitere Tasks / Folgedurchlaeufe: `request_code@0 = NULL`.
3. Schleife:
   a. `DeviceIoControl(h, EXCHANGE_IO, inBuf=id, inLen=8, outBuf=0, outLen=0, overlapped)`
      -> i.d.R. ERROR_IO_PENDING, auf das Overlapped-Event warten.
   b. Nach Completion steht ein Client-Request im Puffer (Header@0 incl. io_tag,
      Op-Struct@24, ggf. Payload@4096).
   c. Opcode@24 dispatchen: INFO->INFO_RESP; READ->Engine.read in Puffer@4096,
      READ_RESP@24; WRITE->Engine.write aus Puffer@4096, WRITE_RESP@24;
      UNMAP/ZERO->Ranges@4096; CLOSE->Shutdown; SHARED/SCSI optional.
   d. io_tag@8 nicht anfassen. Response@24 schreiben. Zurueck zu a. (gleicher Puffer).
   - Bei ERROR_INSUFFICIENT_BUFFER: Puffer verdoppeln, neu LOCK_MEMORY, Schleife neu.

## 6. Nebenlaeufigkeit (QD)

- Ein Exchange-Task = ein ausstehender EXCHANGE_IO = QD1-Beitrag. Hoehere QD = mehr
  parallele Tasks, jeder mit **eigenem** gelocktem Puffer und eigenem Overlapped.
- C#-Referenz startet dynamisch neue Tasks: sobald `concurrentRequests >=
  ioExchangeBufferCounter` (und Provider parallel-faehig), wird ein weiterer
  RunExchangeAsync gequeued. Fuer OWC: fixer Worker-Pool (z. B. cores*0.75) oder
  dynamisch wachsend bis Deckel; jeder Worker eigener Puffer.

## 7. Shutdown / Recovery

- CLOSE (5) -> Server beendet sauber.
- Server-Absturz/Handle-Close -> IRP_MJ_CLEANUP -> DevIoDrvCancelAll: alle Client-IRPs
  mit STATUS_DEVICE_DOES_NOT_EXIST, phdskmnt sieht Device-Fehler (in Phase 0 M5 als
  recoverbar ohne Bluescreen belegt).

## 8. KERN-BEFUND: Flush/Durability

- **Das Protokoll hat KEINEN Flush-Opcode.** `DevIoDrvDispatchFlushBuffers`
  (dispatch.cpp:708-713) completet IRP_MJ_FLUSH_BUFFERS lokal mit STATUS_SUCCESS und
  leitet ihn NICHT an den Server weiter. Ein OS-/Dateisystem-Flush (FlushFileBuffers,
  NTFS-/DB-fsync) erreicht die OWC-Engine ueber diesen Pfad also NICHT.
- Folge: OWC kann einen OS-Flush NICHT als Schreibbarriere nutzen (anders als beim
  iSCSI-Pfad, wo SCSI SYNCHRONIZE_CACHE das Target erreicht).
- Optionen fuer Phase 1 (Design-Entscheidung, in M2/M4 zu treffen):
  1. **Journal-Durability (empfohlen):** Jeder per WRITE_RESP ge-ACKte Write muss
     crash-sicher persistiert sein (eigenes WAL/Journal der Engine, SPEC-Befund 1).
     Dann ist das Fehlen von Flush unkritisch, weil es keinen "gepuffert, noch nicht
     durabel"-Zustand nach ACK gibt. Kostet: jeder Write vor ACK ins Journal.
  2. **SCSI-Pfad pruefen:** Mit IMDPROXY_FLAG_SUPPORTS_SCSI (0x08) koennte phdskmnt
     SYNCHRONIZE_CACHE als REQ_SCSI(8) weiterreichen -> echter Flush-Opcode-Ersatz.
     MUSS per Treiber-RE/Test verifiziert werden (unbestaetigt).
  3. **Write-through Backing:** Backing-Writes mit FILE_FLAG_WRITE_THROUGH, kein
     Defer-Write. Sicher, aber verschenkt den Cache-Vorteil.
- Dieser Befund gehoert in results/phase0.md-Produktionspflichten und steuert das
  Engine-Durability-Design.

## 9. Offene Punkte (RE/Test noetig)

- SYNCHRONIZE_CACHE via REQ_SCSI: sendet phdskmnt das ueberhaupt? (Treiber-RE / Test)
- Exaktes SCSI-Payload-Offset/-Layout, falls SCSI gebraucht wird.
- Reales req_alignment, das phdskmnt erwartet (SectorSize-Annahme 512/4096).
- Max-Transfer, das phdskmnt pro IO sendet (steuert die noetige Puffergroesse).
