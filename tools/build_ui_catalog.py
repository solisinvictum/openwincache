"""Build the Rust-side translation catalog used by `crate::i18n`.

Keys are the English source strings as they appear at runtime (i.e. after Rust
escape processing). The UI catalog is shared by `errors.rs` and `main.rs`.
"""
import io
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEST = ROOT / "crates" / "ui" / "locales" / "pt-BR" / "rust.json"
SOURCES = [
    ROOT / "crates" / "ui" / "src" / "errors.rs",
    ROOT / "crates" / "ui" / "src" / "main.rs",
    ROOT / "crates" / "ui" / "src" / "folder_picker.rs",
    ROOT / "crates" / "ui" / "src" / "updater" / "mod.rs",
    ROOT / "crates" / "ui" / "src" / "updater" / "notes.rs",
]

T = {
    # ---- errors.rs ----
    "Your cached drive doesn't have a drive letter assigned yet, so folders can't be pre-warmed.":
        "Sua unidade em cache ainda não tem uma letra de unidade atribuída, então as pastas não podem ser pré-aquecidas.",
    "Your cached drive doesn't have a drive letter assigned yet, so folder rules can't be added.":
        "Sua unidade em cache ainda não tem uma letra de unidade atribuída, então regras de pasta não podem ser adicionadas.",
    "Please enter a full folder path on your cached drive (for example, {example_drive}\\Games).":
        "Insira um caminho completo de pasta na sua unidade em cache (por exemplo, {example_drive}\\Games).",
    "Please enter a full folder path on your cached drive (for example, {first}\\Games).":
        "Insira um caminho completo de pasta na sua unidade em cache (por exemplo, {first}\\Games).",
    "Please enter a full folder path on your cached drive.":
        "Insira um caminho completo de pasta na sua unidade em cache.",
    "{a} or {b}": "{a} ou {b}",
    "{head}, or {last}": "{head} ou {last}",
    "pre-warmed": "pré-aquecidas",
    "added as folder rules": "adicionadas como regras de pasta",
    "your cached drive": "sua unidade em cache",
    "your cached drive ({drive})": "sua unidade em cache ({drive})",
    "your cached drives ({drives})": "suas unidades em cache ({drives})",
    "Only folders on {scope} can be {action}. You selected a folder on {actual}.":
        "Apenas pastas em {scope} podem ser {action}. Você selecionou uma pasta em {actual}.",
    "Only folders on {scope} can be {action}. Please choose a folder on that drive.":
        "Apenas pastas em {scope} podem ser {action}. Escolha uma pasta nessa unidade.",
    "Pre-warming folders isn't available in sandbox mode because the virtual drive doesn't contain real files. Switch to a real drive to pre-warm folders.":
        "O pré-aquecimento de pastas não está disponível no modo sandbox porque a unidade virtual não contém arquivos reais. Mude para uma unidade real para pré-aquecer pastas.",
    "That folder couldn't be found. Check that the folder exists on your cached drive and try again.":
        "Não foi possível encontrar essa pasta. Verifique se ela existe na sua unidade em cache e tente novamente.",
    "Please select a folder rather than a single file.":
        "Selecione uma pasta, não um único arquivo.",
    "A folder is already being pre-warmed. Wait for it to finish or cancel it first.":
        "Uma pasta já está sendo pré-aquecida. Aguarde a conclusão ou cancele primeiro.",
    "Administrator permissions are required for this action. Please restart OpenWinCache as an administrator.":
        "Permissões de administrador são necessárias para esta ação. Reinicie o OpenWinCache como administrador.",
    "Caching isn't set up yet. Complete the setup wizard first to use this feature.":
        "O cache ainda não está configurado. Conclua o assistente de configuração para usar este recurso.",
    "That item could no longer be found. The view has been refreshed.":
        "Esse item não pôde mais ser encontrado. A exibição foi atualizada.",
    "The app couldn't process that request. Try restarting OpenWinCache.":
        "O aplicativo não pôde processar essa solicitação. Tente reiniciar o OpenWinCache.",
    "Couldn't finish saving pending writes to the hard drive, so the drive was kept protected. Check that the drive is connected and try again.":
        "Não foi possível concluir o salvamento das gravações pendentes no HD, então a unidade foi mantida protegida. Verifique se a unidade está conectada e tente novamente.",
    "Couldn't stop caching right now. Close any programs or Explorer windows using files on the cached drive and try again.":
        "Não foi possível parar o cache agora. Feche os programas ou janelas do Explorer que usam arquivos na unidade em cache e tente novamente.",
    "Couldn't switch the caching mode right now. Try flushing pending writes first, then try again.":
        "Não foi possível alternar o modo de cache agora. Tente gravar as gravações pendentes primeiro e depois tente novamente.",
    "Couldn't finish saving pending writes to the hard drive. Make sure the drive is connected and try again.":
        "Não foi possível concluir o salvamento das gravações pendentes no HD. Verifique se a unidade está conectada e tente novamente.",
    "Couldn't finish saving pending writes to the hard drive. Check that the drive is connected and try again.":
        "Não foi possível concluir o salvamento das gravações pendentes no HD. Verifique se a unidade está conectada e tente novamente.",
    "Couldn't clear the cache right now. Please try again in a moment.":
        "Não foi possível limpar o cache agora. Tente novamente em instantes.",
    "Couldn't read the list of drives on this PC. Try refreshing in a moment.":
        "Não foi possível ler a lista de unidades deste PC. Tente atualizar em instantes.",
    "OpenWinCache doesn't have permission to read that folder. Choose another folder or run as administrator.":
        "O OpenWinCache não tem permissão para ler essa pasta. Escolha outra pasta ou execute como administrador.",
    "Couldn't pre-warm that folder right now. Make sure it's an accessible folder on your cached drive and try again.":
        "Não foi possível pré-aquecer essa pasta agora. Verifique se é uma pasta acessível na sua unidade em cache e tente novamente.",
    "Your hard drive was kept offline because the cache may still hold changes that haven't been saved to it yet. Reconnect the drive that holds the cache, then click Apply to finish saving them.":
        "Seu HD foi mantido offline porque o cache ainda pode conter alterações que não foram salvas nele. Reconecte a unidade que contém o cache e clique em Aplicar para concluir o salvamento.",
    "Please choose a folder for the cache file before continuing.":
        "Escolha uma pasta para o arquivo de cache antes de continuar.",
    "The chosen cache size is too small. Please select at least 1 GB.":
        "O tamanho de cache escolhido é muito pequeno. Selecione pelo menos 1 GB.",
    "The cache can't be placed on the same drive you're speeding up. Please choose a different SSD.":
        "O cache não pode ficar na mesma unidade que você está acelerando. Escolha um SSD diferente.",
    "There isn't enough free space on the selected SSD (5 GB is always kept free for safety). Try a smaller cache size or another drive.":
        "Não há espaço livre suficiente no SSD selecionado (5 GB são sempre mantidos livres por segurança). Tente um tamanho de cache menor ou outra unidade.",
    "The Windows system drive is protected and can't be used this way. Please pick a secondary drive.":
        "A unidade do sistema Windows é protegida e não pode ser usada dessa forma. Escolha uma unidade secundária.",
    "No prepared OpenWinCache partition was found on that SSD. Choose a cache file instead or prepare a partition first.":
        "Nenhuma partição do OpenWinCache preparada foi encontrada nesse SSD. Escolha um arquivo de cache ou prepare uma partição primeiro.",
    "Please choose a real SSD drive or partition to store the cache.":
        "Escolha um SSD ou partição real para armazenar o cache.",
    "That cache file still has unsaved data for a different hard drive. Reconnect the original drive to flush it first, or choose a new cache file path.":
        "Esse arquivo de cache ainda tem dados não salvos de outro HD. Reconecte a unidade original para gravá-los primeiro ou escolha um novo caminho de arquivo de cache.",
    "The previously cached hard drive couldn't be found or appears to have changed. Check that the drive is connected and re-select it in the setup wizard.":
        "O HD armazenado em cache anteriormente não foi encontrado ou parece ter mudado. Verifique se a unidade está conectada e selecione-a novamente no assistente de configuração.",
    "The cache file or cached drive is currently in use by another program. Close any apps or Explorer windows using it and try again.":
        "O arquivo de cache ou a unidade em cache está em uso por outro programa. Feche os aplicativos ou janelas do Explorer que o usam e tente novamente.",
    "Administrator permissions are required to set up caching on this drive. Please restart OpenWinCache as an administrator.":
        "Permissões de administrador são necessárias para configurar o cache nesta unidade. Reinicie o OpenWinCache como administrador.",
    "The selected drive or folder couldn't be found. Check that the drive is connected and try again.":
        "A unidade ou pasta selecionada não foi encontrada. Verifique se a unidade está conectada e tente novamente.",
    "Couldn't attach the accelerated drive. Close any programs using the drive, make sure the Windows iSCSI service is running, and try again.":
        "Não foi possível anexar a unidade acelerada. Feche os programas que usam a unidade, verifique se o serviço iSCSI do Windows está em execução e tente novamente.",
    "Your previous cache settings couldn't be read. Please run through the setup wizard to configure caching again.":
        "Não foi possível ler suas configurações de cache anteriores. Execute o assistente de configuração para configurar o cache novamente.",
    "Couldn't turn on caching with these settings. Check that your drives are connected and have enough free space, then try again.":
        "Não foi possível ativar o cache com estas configurações. Verifique se as unidades estão conectadas e com espaço livre suficiente e tente novamente.",
    "A dedicated cache partition uses its full size and can't be resized here.":
        "Uma partição de cache dedicada usa todo o seu tamanho e não pode ser redimensionada aqui.",
    "Caching isn't set up yet. Complete the setup wizard first.":
        "O cache ainda não está configurado. Conclua o assistente de configuração primeiro.",
    "There isn't enough free space on the cache drive for that size (5 GB is always kept free for safety). Try a smaller cache size.":
        "Não há espaço livre suficiente na unidade de cache para esse tamanho (5 GB são sempre mantidos livres por segurança). Tente um tamanho de cache menor.",
    "Couldn't resize the cache because files on the cached drive are currently in use. Close any apps or Explorer windows using it and try again.":
        "Não foi possível redimensionar o cache porque arquivos na unidade em cache estão em uso. Feche os aplicativos ou janelas do Explorer que a usam e tente novamente.",
    "Couldn't finish saving pending writes before resizing. Make sure the hard drive is connected and try again.":
        "Não foi possível concluir o salvamento das gravações pendentes antes de redimensionar. Verifique se o HD está conectado e tente novamente.",
    "Couldn't reattach the accelerated drive after resizing. Close any programs using the drive and try again.":
        "Não foi possível reanexar a unidade acelerada após o redimensionamento. Feche os programas que usam a unidade e tente novamente.",
    "Administrator permissions are required to resize the cache.":
        "Permissões de administrador são necessárias para redimensionar o cache.",
    "Couldn't resize the cache right now. Close any programs using the cached drive, make sure enough free space is available, and try again.":
        "Não foi possível redimensionar o cache agora. Feche os programas que usam a unidade em cache, verifique se há espaço livre suficiente e tente novamente.",
    "The requested drive or folder couldn't be found. Check your selection and try again.":
        "A unidade ou pasta solicitada não foi encontrada. Verifique sua seleção e tente novamente.",
    "Something went wrong while completing that action. Please try again.":
        "Algo deu errado ao concluir essa ação. Tente novamente.",
    "Couldn't reach the OpenWinCache service. Make sure the service is running and try again.":
        "Não foi possível acessar o serviço do OpenWinCache. Verifique se o serviço está em execução e tente novamente.",
    "Permission denied while contacting the OpenWinCache service. Try running OpenWinCache as an administrator.":
        "Permissão negada ao contatar o serviço do OpenWinCache. Tente executar o OpenWinCache como administrador.",
    "The OpenWinCache service is taking longer than expected to respond. Please try again in a moment.":
        "O serviço do OpenWinCache está demorando mais que o esperado para responder. Tente novamente em instantes.",
    "The connection to the OpenWinCache service was interrupted. Please try again.":
        "A conexão com o serviço do OpenWinCache foi interrompida. Tente novamente.",
    "Lost connection to the OpenWinCache service. Make sure it's running and try again.":
        "Perdemos a conexão com o serviço do OpenWinCache. Verifique se ele está em execução e tente novamente.",
    "Waiting for the OpenWinCache service to start…":
        "Aguardando o serviço do OpenWinCache iniciar…",
    "Permission denied when connecting to the OpenWinCache service. Try running as administrator.":
        "Permissão negada ao conectar ao serviço do OpenWinCache. Tente executar como administrador.",
    "The OpenWinCache service is busy right now. Try reconnecting in a moment.":
        "O serviço do OpenWinCache está ocupado agora. Tente reconectar em instantes.",
    "Couldn't connect to the OpenWinCache service. Make sure the service is running and try again.":
        "Não foi possível conectar ao serviço do OpenWinCache. Verifique se o serviço está em execução e tente novamente.",
    "Caching is now active.": "O cache agora está ativo.",
    "Caching has been stopped and your hard drive is back online.":
        "O cache foi parado e seu HD está online novamente.",
    "Caching has been stopped, your hard drive is back online, and the cache file was deleted.":
        "O cache foi parado, seu HD está online novamente e o arquivo de cache foi excluído.",
    "Balanced": "Equilibrado",
    "Gaming & apps": "Jogos e aplicativos",
    "Media & video": "Mídia e vídeo",
    "Custom": "Personalizado",
    "Write-back": "Write-back",
    "Write-through": "Write-through",
    "Workload profile switched to {name}.": "Perfil de uso alterado para {name}.",
    "Performance settings saved.": "Configurações de desempenho salvas.",
    "Caching mode switched to {name}.": "Modo de cache alterado para {name}.",
    "Files with the .{clean} extension will now be excluded from caching.":
        "Arquivos com a extensão .{clean} agora serão excluídos do cache.",
    "Excluded \"{path}\" from the SSD cache.":
        "\"{path}\" foi excluído do cache SSD.",
    "Pinned \"{path}\" to stay in the SSD cache.":
        "\"{path}\" foi fixado para permanecer no cache SSD.",
    "Rule removed.": "Regra removida.",
    "All pending writes have been saved to the hard drive.":
        "Todas as gravações pendentes foram salvas no HD.",
    "Cache cleared. It will refill automatically as you use the drive.":
        "Cache limpo. Ele será preenchido automaticamente conforme você usa a unidade.",
    "Cache resized to {gb} GB.": "Cache redimensionado para {gb} GB.",
    "Cache is full of pinned or actively hot data — nothing was evicted.":
        "O cache está cheio de dados fixados ou ativos — nada foi removido.",
    "Pre-warming started for \"{folder}\".":
        "Pré-aquecimento iniciado para \"{folder}\".",
    "No pre-warm is currently running.": "Nenhum pré-aquecimento está em execução agora.",
    "Cancelling pre-warm… Everything already cached will stay in the SSD cache.":
        "Cancelando o pré-aquecimento… Tudo o que já está em cache permanecerá no cache SSD.",
    "OpenWinCache service is shutting down.":
        "O serviço do OpenWinCache está sendo encerrado.",
    "Changes saved.": "Alterações salvas.",
    "The virtual sandbox took too long to start. Please try again.":
        "O sandbox virtual demorou muito para iniciar. Tente novamente.",
    "Couldn't start the virtual sandbox. Make sure OpenWinCache is installed properly and try again.":
        "Não foi possível iniciar o sandbox virtual. Verifique se o OpenWinCache está instalado corretamente e tente novamente.",
    "Couldn't open the folder browser. You can still type or paste the folder path manually.":
        "Não foi possível abrir o navegador de pastas. Você ainda pode digitar ou colar o caminho da pasta manualmente.",
    "Couldn't restart OpenWinCache as an administrator. Right-click OpenWinCache and choose Run as administrator.":
        "Não foi possível reiniciar o OpenWinCache como administrador. Clique com o botão direito no OpenWinCache e escolha Executar como administrador.",
}

T.update({
    "  ·  {files} skipped to protect hot/pinned data": "  ·  {files} ignorados para proteger dados ativos/fixados",
    "  ·  {size} already cached": "  ·  {size} já em cache",
    "  ·  {size} of older cold cache replaced": "  ·  {size} de cache frio antigo substituídos",
    " (Offline)": " (Offline)",
    "All cache space is currently held by pinned folders or actively hot files, so nothing was evicted. Clear the cache or increase its size in Storage to make room.":
        "Todo o espaço do cache está atualmente ocupado por pastas fixadas ou arquivos muito ativos, então nada foi removido. Limpe o cache ou aumente o tamanho em Armazenamento para abrir espaço.",
    "All eligible files ({count}) were already in the SSD cache. No disk reads were needed.":
        "Todos os arquivos elegíveis ({count}) já estavam no cache SSD. Nenhuma leitura do disco foi necessária.",
    "Allocated size: {gb} GB": "Tamanho alocado: {gb} GB",
    "An I/O error occurred while reading the folder.": "Ocorreu um erro de E/S ao ler a pasta.",
    "Cache is full of protected data": "O cache está cheio de dados protegidos",
    "Cancelled": "Cancelado",
    "Choose a folder for the cache file": "Escolha uma pasta para o arquivo de cache",
    "Choose a folder to always cache": "Escolha uma pasta para sempre manter em cache",
    "Choose a folder to exclude": "Escolha uma pasta para excluir",
    "Choose a folder to pre-warm": "Escolha uma pasta para pré-aquecer",
    "Clearing cache…": "Limpando o cache…",
    "Completed": "Concluído",
    "Connected to the running virtual sandbox.": "Conectado ao sandbox virtual em execução.",
    "Connecting to GitHub…": "Conectando ao GitHub…",
    "Connecting to OpenWinCache…": "Conectando ao OpenWinCache…",
    "Disk {number}": "Disco {number}",
    "Disk {number} — {model}": "Disco {number} — {model}",
    "Disk {number} — {model} ({letters})": "Disco {number} — {model} ({letters})",
    "Downloaded {size}…": "Baixado {size}…",
    "Failed": "Falhou",
    "Finished pre-warming \"{folder}\"": "Pré-aquecimento concluído para \"{folder}\"",
    "Flushing pending writes and stopping caching…": "Gravando as escritas pendentes e parando o cache…",
    "Flushing pending writes to the hard drive…": "Gravando as escritas pendentes no HD…",
    "HDD EWMA: {hdd} us  |  SSD EWMA: {ssd} us": "EWMA do HD: {hdd} us  |  EWMA do SSD: {ssd} us",
    "Hits: {hits}  |  Misses: {misses}  |  Dirty Hits: {dirty}  |  Evictions: {evictions}  |  Bypasses: {bypasses}":
        "Acertos: {hits}  |  Erros: {misses}  |  Acertos sujos: {dirty}  |  Expulsões: {evictions}  |  Desvios: {bypasses}",
    "Inspecting folder contents and applying cache rules…": "Inspecionando o conteúdo da pasta e aplicando as regras de cache…",
    "No eligible files needed pre-warming (folder is empty or excluded by rules).":
        "Nenhum arquivo elegível precisou de pré-aquecimento (a pasta está vazia ou excluída por regras).",
    "OpenWinCache is finishing a restart…": "O OpenWinCache está concluindo uma reinicialização…",
    "OpenWinCache needs administrator permission to start its service.":
        "O OpenWinCache precisa de permissão de administrador para iniciar seu serviço.",
    "Pre-warm cancelled for \"{folder}\"": "Pré-aquecimento cancelado para \"{folder}\"",
    "Pre-warm failed for \"{folder}\"": "Falha no pré-aquecimento de \"{folder}\"",
    "Pre-warming \"{folder}\"": "Pré-aquecendo \"{folder}\"",
    "Protected": "Protegido",
    "Read: {read}  |  Written (Wear): {written}": "Lido: {read}  |  Gravado (desgaste): {written}",
    "Read: {read}  |  Written: {written}": "Lido: {read}  |  Gravado: {written}",
    "Ready": "Pronto",
    "Received an unexpected response from the OpenWinCache service. Try reconnecting.":
        "Recebemos uma resposta inesperada do serviço do OpenWinCache. Tente reconectar.",
    "Resizing cache to {gb} GB…": "Redimensionando o cache para {gb} GB…",
    "SSD Cache File ({path})": "Arquivo de cache SSD ({path})",
    "SSD Partition (Disk {disk_number} Part {partition_number})": "Partição SSD (Disco {disk_number} Parte {partition_number})",
    "Scanning": "Verificando",
    "Scanning \"{folder}\"": "Verificando \"{folder}\"",
    "Setup prompt was cancelled. Select Install now whenever you're ready.":
        "A solicitação de instalação foi cancelada. Selecione Instalar agora quando estiver pronto.",
    "Setup could not be started (internal error).": "Não foi possível iniciar a instalação (erro interno).",
    "Smart-capped": "Limite inteligente",
    "Starting OpenWinCache…": "Iniciando o OpenWinCache…",
    "Starting the virtual sandbox…": "Iniciando o sandbox virtual…",
    "Stopped before any new data was cached.": "Parado antes que novos dados fossem armazenados em cache.",
    "System/Protected": "Sistema/Protegido",
    "The OpenWinCache service isn't installed on this PC. Reinstall OpenWinCache to fix this.":
        "O serviço do OpenWinCache não está instalado neste PC. Reinstale o OpenWinCache para corrigir isso.",
    "Virtual HDD": "HD virtual",
    "Virtual SSD": "SSD virtual",
    "Virtual SSD (In-Memory)": "SSD virtual (em memória)",
    "Virtual SSD (Temp File)": "SSD virtual (arquivo temporário)",
    "Virtual sandbox started (no real drives are touched).": "Sandbox virtual iniciado (nenhuma unidade real é afetada).",
    "Warmed {warmed} across {files} files ({details}).": "Aquecidos {warmed} em {files} arquivos ({details}).",
    "Warmed {warmed} across {files} files into your SSD cache.": "Aquecidos {warmed} em {files} arquivos no seu cache SSD.",
    "What's new in OpenWinCache": "Novidades no OpenWinCache",
    "Write-Back": "Write-Back",
    "Write-Through": "Write-Through",
    "replaced {size} of older cold cache": "substituiu {size} de cache frio antigo",
    "{count} files inspected — ranking highest-impact files for available cache capacity…":
        "{count} arquivos inspecionados — classificando os arquivos de maior impacto para a capacidade de cache disponível…",
    "{endpoint} ({sessions} active)": "{endpoint} ({sessions} ativos)",
    "{files} larger or lower-priority files skipped to protect hot/pinned cache":
        "{files} arquivos maiores ou de prioridade menor ignorados para proteger o cache ativo/fixado",
    "{size} already cached": "{size} já em cache",
    "{size} was warmed before cancelling and remains in your SSD cache.":
        "{size} foram aquecidos antes do cancelamento e permanecem no seu cache SSD.",
    "{warmed} / {total} warmed  ·  {files} files selected": "{warmed} / {total} aquecidos  ·  {files} arquivos selecionados",
    "~{value}x faster": "~{value}x mais rápido",
    "{lo}–{hi}x faster": "{lo}–{hi}x mais rápido",
    "Could not parse GitHub releases response: {error}":
        "Não foi possível interpretar a resposta de versões do GitHub: {error}",
    "No release notes returned.": "Nenhuma nota de versão retornada.",
    "Could not parse release notes from GitHub: {error}":
        "Não foi possível interpretar as notas de versão do GitHub: {error}",
    "This release has no release notes published on GitHub.":
        "Esta versão não tem notas de versão publicadas no GitHub.",
    "This release does not include a Windows Setup installer asset. Open GitHub to download manually.":
        "Esta versão não inclui um instalador do Windows. Abra o GitHub para baixar manualmente.",
    "Invalid installer filename in release.": "Nome de arquivo do instalador inválido na versão.",
    "The update check failed unexpectedly.": "A verificação de atualizações falhou inesperadamente.",
    "The update download failed unexpectedly.": "O download da atualização falhou inesperadamente.",
    "Select the hard drive to accelerate first.": "Selecione primeiro o disco rígido a ser acelerado.",
    "Select the cache partition first.": "Selecione primeiro a partição de cache.",
    "The update download does not come from the OpenWinCache releases on GitHub. Open GitHub to download manually.":
        "O download da atualização não vem das versões do OpenWinCache no GitHub. Abra o GitHub para baixar manualmente.",
    "Could not create updates directory: {error}":
        "Não foi possível criar a pasta de atualizações: {error}",
    "Downloaded installer was empty.": "O instalador baixado está vazio.",
    "Could not verify the installer: the release checksum file (SHA256SUMS.txt) is missing or unreadable. Open GitHub to download manually.":
        "Não foi possível verificar o instalador: o arquivo de somas de verificação da versão (SHA256SUMS.txt) está ausente ou ilegível. Abra o GitHub para baixar manualmente.",
    "Installer checksum verification failed (SHA-256 mismatch). The file was deleted for safety. Try downloading again.":
        "A verificação de soma de verificação do instalador falhou (SHA-256 não corresponde). O arquivo foi excluído por segurança. Tente baixar novamente.",
    "Could not finalize downloaded installer: {error}":
        "Não foi possível finalizar o instalador baixado: {error}",
    "Never checked": "Nunca verificado",
    "Last checked just now": "Verificado agora mesmo",
    "Last checked 1 minute ago": "Verificado há 1 minuto",
    "Last checked {minutes} minutes ago": "Verificado há {minutes} minutos",
    "Last checked 1 hour ago": "Verificado há 1 hora",
    "Last checked {hours} hours ago": "Verificado há {hours} horas",
    "Last checked yesterday": "Verificado ontem",
    "Last checked {days} days ago": "Verificado há {days} dias",
    "Select folder": "Selecionar pasta",
    "January": "janeiro",
    "February": "fevereiro",
    "March": "março",
    "April": "abril",
    "May": "maio",
    "June": "junho",
    "July": "julho",
    "August": "agosto",
    "September": "setembro",
    "October": "outubro",
    "November": "novembro",
    "December": "dezembro",
    "{month} {day}, {year}": "{day} de {month} de {year}",
})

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
    keys = set()
    for src in SOURCES:
        if not src.exists():
            continue
        text = src.read_text(encoding="utf-8")
        cut = text.find("#[cfg(test)]")
        if cut >= 0:
            text = text[:cut]
        for m in lit.finditer(text):
            keys.add(unescape(m.group(1)))
    return keys


# Keys that are looked up through a variable rather than a `t("...")` literal.
# `updater/notes.rs` passes the month name to `t(month_name)`, so the extractor
# can't see them; keep them in the catalog explicitly.
EXTRA_KEYS = {
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
}


def main() -> int:
    keys = used_keys() | EXTRA_KEYS
    missing = sorted(keys - T.keys())
    unused = sorted(T.keys() - keys)
    if missing:
        print(f"{len(missing)} used key(s) missing from the catalog:")
        for k in missing:
            print("  " + repr(k))
        return 1
    if unused:
        print(f"note: {len(unused)} catalog entries not referenced yet (main.rs may still be pending)")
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
