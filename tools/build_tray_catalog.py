"""Build the tray-side translation catalog used by `crate::i18n`."""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEST = ROOT / "crates" / "tray" / "locales" / "pt-BR" / "rust.json"
SOURCE = ROOT / "crates" / "tray" / "src" / "main.rs"

T = {
    "Checking OpenWinCache…": "Verificando o OpenWinCache…",
    "OpenWinCache: caching {drives}": "OpenWinCache: armazenando em cache {drives}",
    "OpenWinCache: caching active": "OpenWinCache: cache ativo",
    "Write-back": "Write-back",
    "Write-through": "Write-through",
    "{mode} · {rate}% hits · {pending} pending": "{mode} · {rate}% de acertos · {pending} pendentes",
    "{mode} · {rate}% hits": "{mode} · {rate}% de acertos",
    "OpenWinCache service is not installed": "O serviço do OpenWinCache não está instalado",
    "The OpenWinCache helper {path} is missing. Please reinstall OpenWinCache.":
        "O auxiliar do OpenWinCache {path} não foi encontrado. Reinstale o OpenWinCache.",
    "The action failed unexpectedly.": "A ação falhou inesperadamente.",
    "Reinstall OpenWinCache to enable caching": "Reinstale o OpenWinCache para ativar o cache",
    "OpenWinCache is not running": "O OpenWinCache não está em execução",
    "Open OpenWinCache to start caching": "Abra o OpenWinCache para iniciar o cache",
    "OpenWinCache is starting…": "O OpenWinCache está iniciando…",
    "OpenWinCache is stopping…": "O OpenWinCache está parando…",
    "Saving {size} of pending writes and disconnecting":
        "Salvando {size} de gravações pendentes e desconectando",
    "Saving cache metadata and disconnecting": "Salvando os metadados do cache e desconectando",
    "Waiting for your drives to be ready": "Aguardando suas unidades ficarem prontas",
    "OpenWinCache is not set up yet": "O OpenWinCache ainda não está configurado",
    "Click to choose a drive to speed up": "Clique para escolher uma unidade a acelerar",
    "OpenWinCache: caching is paused": "OpenWinCache: o cache está pausado",
    "Click to see what went wrong": "Clique para ver o que deu errado",
    "Can't reach the OpenWinCache service": "Não é possível acessar o serviço do OpenWinCache",
    "OpenWinCache stopped caching": "O OpenWinCache parou o cache",
    "The OpenWinCache service stopped unexpectedly. Open OpenWinCache to start it again.":
        "O serviço do OpenWinCache parou inesperadamente. Abra o OpenWinCache para iniciá-lo novamente.",
    "Couldn't open OpenWinCache ({path}): {error}":
        "Não foi possível abrir o OpenWinCache ({path}): {error}",
    "Administrator permission was not granted.": "A permissão de administrador não foi concedida.",
    "Couldn't run {path}: {error}": "Não foi possível executar {path}: {error}",
    "The OpenWinCache service could not be changed. See %ProgramData%\\OpenWinCache\\logs.":
        "Não foi possível alterar o serviço do OpenWinCache. Consulte %ProgramData%\\OpenWinCache\\logs.",
    "Couldn't stop the OpenWinCache service: {error}":
        "Não foi possível parar o serviço do OpenWinCache: {error}",
    "Couldn't start the OpenWinCache service: {error}":
        "Não foi possível iniciar o serviço do OpenWinCache: {error}",
    "Open OpenWinCache": "Abrir o OpenWinCache",
    "Start caching": "Iniciar o cache",
    "Start with Windows": "Iniciar com o Windows",
    "Exit OpenWinCache": "Sair do OpenWinCache",
    "Exit OpenWinCache?\n\nCaching stops and any pending writes are saved to your hard drive first. Your drive keeps working normally, just without the SSD cache.\n\nOpen OpenWinCache again any time to resume caching.":
        "Sair do OpenWinCache?\n\nO cache será interrompido e todas as gravações pendentes serão salvas no seu HD primeiro. Sua unidade continua funcionando normalmente, apenas sem o cache SSD.\n\nAbra o OpenWinCache novamente a qualquer momento para retomar o cache.",
    "OpenWinCache: stopping…\nSaving {size} of pending writes":
        "OpenWinCache: parando…\nSalvando {size} de gravações pendentes",
    "OpenWinCache: stopping…\nDisconnecting cache":
        "OpenWinCache: parando…\nDesconectando o cache",
    "Couldn't change the startup setting: {error}":
        "Não foi possível alterar a configuração de inicialização: {error}",
}

ESC = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}


def unescape(s: str) -> str:
    out = []
    i = 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            out.append(ESC.get(s[i + 1], s[i + 1]))
            i += 2
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def used_keys() -> set[str]:
    lit = re.compile(r'\b(?:t|tf)\(\s*"((?:[^"\\]|\\.)*)"')
    text = SOURCE.read_text(encoding="utf-8")
    cut = text.find("#[cfg(test)]")
    if cut >= 0:
        text = text[:cut]
    return {unescape(m.group(1)) for m in lit.finditer(text)}


def main() -> int:
    keys = used_keys()
    missing = sorted(keys - T.keys())
    unused = sorted(T.keys() - keys)
    if missing:
        print(f"{len(missing)} used key(s) missing from the catalog:")
        for k in missing:
            print("  " + repr(k))
        return 1
    if unused:
        print(f"note: {len(unused)} unused catalog entries:")
        for k in unused:
            print("  " + repr(k))
    DEST.parent.mkdir(parents=True, exist_ok=True)
    DEST.write_text(
        json.dumps({k: T[k] for k in sorted(keys)}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="",
    )
    print(f"{len(keys)} keys written to {DEST}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
