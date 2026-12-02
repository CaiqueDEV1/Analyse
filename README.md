# Analyse
# Configurações iniciais
$Dias = 30
$DataInicio = (Get-Date).AddDays(-$Dias)
$PastaSaida = "C:\Temp"
$DataArquivo = Get-Date -Format "yyyy-MM-dd"
$ArquivoCSV = "$PastaSaida\Auditoria_AD_$DataArquivo.csv"

if (-not (Test-Path -Path $PastaSaida)) {
    New-Item -ItemType Directory -Path $PastaSaida | Out-Null
}

Write-Host "Buscando eventos dos últimos $Dias dias..." -ForegroundColor Cyan

# Busca eventos: Criação (4720), Exclusão (4726) e Adição em Grupo (4728 e 4732)
$Eventos = Get-WinEvent -FilterHashtable @{
    LogName   = 'Security'
    ID        = 4720, 4726, 4728, 4732
    StartTime = $DataInicio
} -ErrorAction SilentlyContinue

if ($null -eq $Eventos) {
    Write-Host "Nenhum evento encontrado no período (verifique se está rodando como Administrador)." -ForegroundColor Yellow
    exit
}

$Relatorio = foreach ($Evento in $Eventos) {
    $Xml = [xml]$Evento.ToXml()
    $Dados = $Xml.Event.EventData.Data
    $ExecutadoPor = ($Dados | Where-Object { $_.Name -eq 'SubjectUserName' }).'#text'

    # Caso 1: Criação ou Exclusão de Usuário
    if ($Evento.Id -in 4720, 4726) {
        [PSCustomObject]@{
            DataHora     = $Evento.TimeCreated.ToString("dd/MM/yyyy HH:mm:ss")
            Acao         = if ($Evento.Id -eq 4720) { "Usuário Criado" } else { "Usuário Excluído" }
            UsuarioAlvo  = ($Dados | Where-Object { $_.Name -eq 'TargetUserName' }).'#text'
            GrupoAlvo    = "-"
            ExecutadoPor = $ExecutadoPor
            ServidorDC   = $Evento.MachineName
        }
    }
    # Caso 2: Adição em Grupo (Filtra apenas grupos com 'Admin' no nome)
    elseif ($Evento.Id -in 4728, 4732) {
        $NomeGrupo = ($Dados | Where-Object { $_.Name -eq 'TargetUserName' }).'#text'
        
        if ($NomeGrupo -match "Admin") {
            # Nos eventos 4728/4732, o usuário adicionado vem no campo MemberName (em formato DN)
            $MembroDN = ($Dados | Where-Object { $_.Name -eq 'MemberName' }).'#text'
            # Limpa o formato CN=Nome,OU=... para exibir apenas o nome limpo
            $UsuarioLimpo = if ($MembroDN -match "CN=([^,]+)") { $Matches[1] } else { $MembroDN }

            [PSCustomObject]@{
                DataHora     = $Evento.TimeCreated.ToString("dd/MM/yyyy HH:mm:ss")
                Acao         = "Adicionado a Grupo ADM"
                UsuarioAlvo  = $UsuarioLimpo
                GrupoAlvo    = $NomeGrupo
                ExecutadoPor = $ExecutadoPor
                ServidorDC   = $Evento.MachineName
            }
        }
    }
}

# Contadores para o resumo na tela
$Criados    = @($Relatorio | Where-Object { $_.Acao -eq "Usuário Criado" }).Count
$Excluidos  = @($Relatorio | Where-Object { $_.Acao -eq "Usuário Excluído" }).Count
$AdmsAdd    = @($Relatorio | Where-Object { $_.Acao -eq "Adicionado a Grupo ADM" }).Count

Write-Host "`n=== RESUMO DE AUDITORIA AD (Últimos $Dias dias) ===" -ForegroundColor White
Write-Host "Usuários Criados:          $Criados" -ForegroundColor Green
Write-Host "Usuários Excluídos:        $Excluidos" -ForegroundColor Yellow
Write-Host "Adicionados a Grupo ADM:   $AdmsAdd`n" -ForegroundColor Red

# Exibe tabela e exporta CSV
$Relatorio | Format-Table -AutoSize
$Relatorio | Export-Csv -Path $ArquivoCSV -NoTypeInformation -Encoding UTF8 -Delimiter ";"

Write-Host "Relatório salvo em: $ArquivoCSV" -ForegroundColor Cyan
