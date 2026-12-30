LINUX = ("linux",)
UNIX = ("linux", "macos")
ALL = ("linux", "macos", "windows")

RECON = "Reconhecimento e OSINT"
NETWORK = "Varredura de rede"
WEB = "Aplicações web"
PASSWORDS = "Senhas e hashes"
WIRELESS = "Wireless"
EXPLOIT = "Exploração e verificação"
TRAFFIC = "Tráfego e sniffing"
FORENSICS = "Forense"
TLS = "SSL/TLS e criptografia"
DEFENSE = "Defesa e auditoria"
UTILITY = "Utilitários de rede"

CATEGORIES = (RECON, NETWORK, WEB, PASSWORDS, WIRELESS, EXPLOIT, TRAFFIC, FORENSICS, TLS, DEFENSE, UTILITY)


def tool(tool_id, name, category, description, binaries, presets, kind="net", os_support=UNIX, install=None, hint="", parser="", note="", home=""):
    return {
        "id": tool_id,
        "name": name,
        "category": category,
        "description": description,
        "binaries": list(binaries),
        "presets": [{"label": label, "args": args} for label, args in presets],
        "kind": kind,
        "os": list(os_support),
        "install": install or {},
        "hint": hint,
        "parser": parser,
        "note": note,
        "home": home,
    }


HOST = "host ou IP autorizado"
URL = "https://seu-site.com/"
FILE = "caminho do arquivo"

EXTERNAL = (
    tool("nmap", "Nmap", NETWORK, "Mapeador de rede: hosts ativos, portas abertas, serviços, versões, sistema operacional e scripts NSE de verificação.", ["nmap"],
         [("Descoberta rápida (100 portas)", "-T4 -F {target}"), ("Portas e versões de serviços", "-sV -T4 {target}"), ("Scripts padrão e versões", "-sC -sV {target}"), ("Todas as 65535 portas", "-p- -T4 {target}"), ("Verificação de vulnerabilidades (NSE vuln)", "-sV --script vuln {target}"), ("Sistema operacional (precisa de administrador)", "-O {target}")],
         os_support=ALL, install={"apt": "nmap", "winget": "Insecure.Nmap", "choco": "nmap", "brew": "nmap"}, hint=HOST, parser="nmap", home="https://nmap.org"),
    tool("masscan", "Masscan", NETWORK, "Varredura de portas em velocidade muito alta para faixas grandes de IPs.", ["masscan"],
         [("Portas comuns, 1000 pacotes/s", "-p80,443,22,21,25,3306,3389,8080 --rate 1000 {target}")], os_support=ALL, install={"apt": "masscan", "brew": "masscan", "choco": "masscan"}, hint="faixa autorizada, ex: 192.168.0.0/24"),
    tool("arp-scan", "arp-scan", NETWORK, "Descobre hosts da rede local por ARP, com fabricante da placa.", ["arp-scan"], [("Rede local", "--localnet")], kind="local", os_support=UNIX, install={"apt": "arp-scan", "brew": "arp-scan"}),
    tool("netdiscover", "netdiscover", NETWORK, "Descoberta ativa e passiva de hosts por ARP.", ["netdiscover"], [("Faixa informada", "-r {target} -P")], os_support=LINUX, install={"apt": "netdiscover"}, hint="192.168.0.0/24"),
    tool("hping3", "hping3", NETWORK, "Montador de pacotes TCP/IP para testar firewalls e a resposta de portas.", ["hping3"], [("SYN na porta 80, 4 pacotes", "-S -p 80 -c 4 {target}")], os_support=UNIX, install={"apt": "hping3", "brew": "hping"}, hint=HOST),
    tool("nbtscan", "nbtscan", NETWORK, "Coleta nomes NetBIOS de uma rede.", ["nbtscan"], [("Varredura NetBIOS", "{target}")], os_support=UNIX, install={"apt": "nbtscan", "brew": "nbtscan"}, hint="192.168.0.0/24"),
    tool("enum4linux", "enum4linux", NETWORK, "Enumeração de compartilhamentos, usuários e políticas em hosts Windows e Samba.", ["enum4linux", "enum4linux-ng"], [("Enumeração completa", "-a {target}")], os_support=LINUX, install={"apt": "enum4linux"}, hint=HOST),
    tool("smbclient", "smbclient", NETWORK, "Cliente SMB para listar compartilhamentos.", ["smbclient"], [("Listar compartilhamentos sem senha", "-L //{target} -N")], os_support=UNIX, install={"apt": "smbclient", "brew": "samba"}, hint=HOST),
    tool("snmpwalk", "snmpwalk", NETWORK, "Percorre a MIB SNMP de um equipamento.", ["snmpwalk"], [("SNMP v2c, comunidade public", "-v2c -c public {target}")], os_support=UNIX, install={"apt": "snmp", "brew": "net-snmp"}, hint=HOST),
    tool("traceroute", "Traceroute", NETWORK, "Mostra o caminho de roteadores até o destino.", ["traceroute", "tracert"], [("Rota até o destino", "{target}")], os_support=ALL, hint=HOST),
    tool("whois", "Whois", RECON, "Consulta registros de domínio e de blocos de IP.", ["whois"], [("Consultar", "{target}")], os_support=UNIX, install={"apt": "whois", "brew": "whois", "choco": "whois"}, hint="dominio.com"),
    tool("nslookup", "nslookup", RECON, "Consulta registros DNS (A, MX, NS, TXT).", ["nslookup"], [("Registro padrão", "{target}"), ("Servidores de e-mail (MX)", "-type=MX {target}"), ("Servidores de nome (NS)", "-type=NS {target}"), ("TXT (SPF, DKIM)", "-type=TXT {target}")], os_support=ALL, hint="dominio.com"),
    tool("dig", "dig", RECON, "Consulta DNS detalhada, incluindo DNSSEC e transferência de zona.", ["dig"], [("Todos os registros", "{target} ANY +noall +answer"), ("Servidores de nome", "{target} NS +short"), ("Rastrear a resolução", "{target} +trace")], os_support=UNIX, install={"apt": "dnsutils", "brew": "bind"}, hint="dominio.com"),
    tool("dnsrecon", "dnsrecon", RECON, "Enumeração de DNS: registros padrão, subdomínios por lista e transferência de zona.", ["dnsrecon"], [("Enumeração padrão", "-d {target}"), ("Teste de transferência de zona", "-d {target} -t axfr")], os_support=ALL, install={"apt": "dnsrecon", "pip": "dnsrecon"}, hint="dominio.com"),
    tool("fierce", "fierce", RECON, "Localiza hosts não contíguos de um domínio por DNS.", ["fierce"], [("Varredura DNS", "--domain {target}")], os_support=ALL, install={"apt": "fierce", "pip": "fierce"}, hint="dominio.com"),
    tool("theharvester", "theHarvester", RECON, "Coleta e-mails, subdomínios e nomes de fontes públicas (OSINT).", ["theHarvester", "theharvester"], [("Fontes sem chave de API", "-d {target} -b crtsh,hackertarget,rapiddns -l 200")], os_support=UNIX, install={"apt": "theharvester"}, hint="dominio.com"),
    tool("amass", "OWASP Amass", RECON, "Mapeamento de superfície de ataque e enumeração de subdomínios.", ["amass"], [("Enumeração passiva", "enum -passive -d {target}")], os_support=ALL, install={"apt": "amass", "brew": "amass"}, hint="dominio.com"),
    tool("subfinder", "Subfinder", RECON, "Descoberta passiva de subdomínios.", ["subfinder"], [("Subdomínios", "-d {target} -silent")], os_support=ALL, install={"apt": "subfinder", "brew": "subfinder"}, hint="dominio.com"),
    tool("whatweb", "WhatWeb", WEB, "Identifica tecnologias de sites: CMS, frameworks, servidores e bibliotecas.", ["whatweb"], [("Normal", "-a 1 {target}"), ("Agressivo (mais requisições)", "-a 3 {target}")], os_support=UNIX, install={"apt": "whatweb", "brew": "whatweb"}, hint=URL),
    tool("wafw00f", "wafw00f", WEB, "Detecta firewalls de aplicação web (WAF).", ["wafw00f"], [("Detectar WAF", "{target}")], os_support=ALL, install={"pip": "wafw00f", "apt": "wafw00f"}, hint=URL),
    tool("nikto", "Nikto", WEB, "Scanner de servidores web: arquivos perigosos, versões antigas e configurações fracas.", ["nikto", "nikto.pl"], [("Varredura padrão", "-h {target}"), ("Sem esperar mais de 10 min", "-h {target} -maxtime 600s")], os_support=UNIX, install={"apt": "nikto", "brew": "nikto"}, hint=URL),
    tool("gobuster", "Gobuster", WEB, "Força bruta de diretórios, arquivos, subdomínios e hosts virtuais.", ["gobuster"], [("Diretórios (lista informada)", "dir -u {target} -w {wordlist}"), ("Subdomínios (lista informada)", "dns -d {target} -w {wordlist}")], os_support=ALL, install={"apt": "gobuster", "brew": "gobuster"}, hint=URL, note="Informe o caminho da lista em Lista de palavras."),
    tool("ffuf", "ffuf", WEB, "Fuzzer web rápido para caminhos, parâmetros e cabeçalhos. Use FUZZ onde quiser variar.", ["ffuf"], [("Diretórios", "-u {target}/FUZZ -w {wordlist} -mc 200,204,301,302,307,401,403"), ("Parâmetros GET", "-u {target}?FUZZ=1 -w {wordlist} -fs 0")], os_support=ALL, install={"apt": "ffuf", "brew": "ffuf"}, hint=URL),
    tool("feroxbuster", "Feroxbuster", WEB, "Descoberta recursiva de conteúdo escrita em Rust.", ["feroxbuster"], [("Recursivo", "-u {target} -w {wordlist} -t 30")], os_support=ALL, install={"apt": "feroxbuster", "brew": "feroxbuster"}, hint=URL),
    tool("dirb", "DIRB", WEB, "Scanner clássico de conteúdo web por dicionário.", ["dirb"], [("Lista informada", "{target} {wordlist}")], os_support=UNIX, install={"apt": "dirb", "brew": "dirb"}, hint=URL),
    tool("wfuzz", "Wfuzz", WEB, "Fuzzer web flexível para parâmetros, formulários e autenticação. Use FUZZ onde quiser variar.", ["wfuzz"], [("Diretórios", "-w {wordlist} --hc 404 {target}/FUZZ")], os_support=ALL, install={"pip": "wfuzz", "apt": "wfuzz"}, hint=URL),
    tool("sqlmap", "sqlmap", WEB, "Detecta e verifica falhas de SQL injection, com suporte a vários bancos.", ["sqlmap", "sqlmap.py"], [("Detectar (batch, nível 1)", "-u {target} --batch --level 1 --risk 1"), ("Listar bancos (se vulnerável)", "-u {target} --batch --dbs"), ("Formulários da página", "-u {target} --batch --forms --crawl 1")], os_support=ALL, install={"pip": "sqlmap", "apt": "sqlmap", "brew": "sqlmap"}, hint="https://site.com/pagina.php?id=1", home="https://sqlmap.org"),
    tool("wpscan", "WPScan", WEB, "Scanner de WordPress: versão, plugins, temas e usuários vulneráveis.", ["wpscan"], [("Enumerar plugins e temas", "--url {target} -e vp,vt --no-update"), ("Enumerar usuários", "--url {target} -e u --no-update")], os_support=UNIX, install={"apt": "wpscan", "brew": "wpscan"}, hint=URL),
    tool("nuclei", "Nuclei", WEB, "Scanner por modelos da comunidade para CVEs, configurações e exposições.", ["nuclei"], [("Severidade alta e crítica", "-u {target} -severity high,critical -jsonl -silent"), ("Tecnologias e exposições", "-u {target} -tags tech,exposure -jsonl -silent")], os_support=ALL, install={"apt": "nuclei", "brew": "nuclei"}, hint=URL, parser="jsonl"),
    tool("commix", "commix", WEB, "Detecta e verifica falhas de injeção de comandos.", ["commix"], [("Detectar", "--url={target} --batch")], os_support=UNIX, install={"apt": "commix", "brew": "commix"}, hint="https://site.com/pagina.php?cmd=1"),
    tool("john", "John the Ripper", PASSWORDS, "Auditoria de senhas por hash: dicionário, regras e modo incremental.", ["john"], [("Quebrar com a lista padrão", "{target}"), ("Com wordlist", "--wordlist={wordlist} {target}"), ("Mostrar já quebradas", "--show {target}"), ("Formatos suportados", "--list=formats")], kind="local", os_support=ALL, install={"apt": "john", "brew": "john"}, hint="arquivo com hashes"),
    tool("hashcat", "Hashcat", PASSWORDS, "Auditoria de hashes acelerada por GPU, com centenas de formatos.", ["hashcat"], [("MD5 por dicionário (-m 0)", "-m 0 -a 0 {target} {wordlist}"), ("SHA-256 por dicionário (-m 1400)", "-m 1400 -a 0 {target} {wordlist}"), ("NTLM por dicionário (-m 1000)", "-m 1000 -a 0 {target} {wordlist}"), ("Benchmark do hardware", "-b"), ("Mostrar quebradas (MD5)", "-m 0 --show {target}")], kind="local", os_support=ALL, install={"apt": "hashcat", "brew": "hashcat", "choco": "hashcat"}, hint="arquivo com hashes"),
    tool("hydra", "THC-Hydra", PASSWORDS, "Teste de força de senhas em serviços de rede (SSH, FTP, HTTP, SMB e outros). Só em contas suas ou com autorização.", ["hydra"], [("SSH com listas informadas", "-L {userlist} -P {wordlist} -t 4 ssh://{target}"), ("FTP com listas informadas", "-L {userlist} -P {wordlist} -t 4 ftp://{target}")], os_support=UNIX, install={"apt": "hydra", "brew": "hydra"}, hint=HOST),
    tool("medusa", "Medusa", PASSWORDS, "Teste de senhas em paralelo para vários serviços.", ["medusa"], [("SSH", "-h {target} -U {userlist} -P {wordlist} -M ssh")], os_support=UNIX, install={"apt": "medusa", "brew": "medusa"}, hint=HOST),
    tool("ncrack", "Ncrack", PASSWORDS, "Teste de autenticação de alta velocidade da equipe do Nmap.", ["ncrack"], [("SSH", "-U {userlist} -P {wordlist} ssh://{target}")], os_support=ALL, install={"apt": "ncrack", "brew": "ncrack"}, hint=HOST),
    tool("hashid", "hashID", PASSWORDS, "Identifica o tipo de um hash.", ["hashid", "hash-identifier"], [("Identificar", "{target}")], kind="local", os_support=ALL, install={"pip": "hashid", "apt": "hashid"}, hint="o hash"),
    tool("cewl", "CeWL", PASSWORDS, "Gera uma lista de palavras a partir do conteúdo de um site, útil para auditoria de senhas.", ["cewl"], [("Palavras com 5+ letras", "-m 5 -d 1 {target}")], os_support=UNIX, install={"apt": "cewl", "brew": "cewl"}, hint=URL),
    tool("crunch", "Crunch", PASSWORDS, "Gera listas de palavras por padrão de caracteres.", ["crunch"], [("4 a 4 dígitos", "4 4 0123456789")], kind="local", os_support=LINUX, install={"apt": "crunch"}),
    tool("aircrack-ng", "Aircrack-ng", WIRELESS, "Auditoria de chaves Wi-Fi (WEP e WPA/WPA2) a partir de capturas de redes suas.", ["aircrack-ng"], [("Capturas com lista", "-w {wordlist} {target}"), ("Benchmark", "-S")], kind="local", os_support=ALL, install={"apt": "aircrack-ng", "brew": "aircrack-ng"}, hint="captura .cap ou .pcap"),
    tool("airodump-ng", "Airodump-ng", WIRELESS, "Captura de pacotes 802.11 e lista de redes próximas. Precisa de placa em modo monitor.", ["airodump-ng"], [("Escutar a interface", "{target}")], kind="local", os_support=LINUX, install={"apt": "aircrack-ng"}, hint="interface, ex: wlan0mon"),
    tool("airmon-ng", "Airmon-ng", WIRELESS, "Liga e desliga o modo monitor da placa Wi-Fi.", ["airmon-ng"], [("Listar interfaces", "")], kind="local", os_support=LINUX, install={"apt": "aircrack-ng"}),
    tool("kismet", "Kismet", WIRELESS, "Detector de redes sem fio, sniffer e sistema de detecção de intrusão.", ["kismet"], [("Interface informada", "-c {target}")], kind="local", os_support=UNIX, install={"apt": "kismet", "brew": "kismet"}, hint="interface"),
    tool("metasploit", "Metasploit Framework", EXPLOIT, "Framework de verificação de vulnerabilidades e testes de intrusão autorizados.", ["msfconsole"], [("Versão", "-v"), ("Buscar módulo", "-q -x \"search {target}; exit\""), ("Console com comandos próprios", "-q -x \"{target}\"")], kind="local", os_support=ALL, install={"apt": "metasploit-framework", "brew": "metasploit", "choco": "metasploit"}, hint="termo de busca ou comandos do console", note="Para testar um alvo, use os comandos do console (use, set RHOSTS, check) em Comandos próprios. Só com autorização."),
    tool("searchsploit", "SearchSploit", EXPLOIT, "Busca offline no Exploit-DB por exploits e provas de conceito.", ["searchsploit"], [("Buscar", "{target}"), ("Saída JSON", "-j {target}")], kind="local", os_support=UNIX, install={"apt": "exploitdb", "brew": "exploitdb"}, hint="ex: apache 2.4"),
    tool("tshark", "TShark", TRAFFIC, "Captura e análise de pacotes por linha de comando (Wireshark).", ["tshark"], [("Listar interfaces", "-D"), ("Capturar 100 pacotes", "-i {target} -c 100"), ("Ler uma captura", "-r {target}"), ("Resumo de conversas TCP", "-r {target} -q -z conv,tcp")], kind="local", os_support=ALL, install={"apt": "tshark", "brew": "wireshark", "winget": "WiresharkFoundation.Wireshark", "choco": "wireshark"}, hint="interface ou arquivo .pcap"),
    tool("wireshark", "Wireshark", TRAFFIC, "Analisador gráfico de protocolos de rede.", ["wireshark"], [("Abrir", "")], kind="gui", os_support=ALL, install={"apt": "wireshark", "brew": "wireshark", "winget": "WiresharkFoundation.Wireshark", "choco": "wireshark"}),
    tool("tcpdump", "tcpdump", TRAFFIC, "Captura de pacotes leve por linha de comando.", ["tcpdump"], [("50 pacotes na interface", "-i {target} -c 50 -nn")], kind="local", os_support=UNIX, install={"apt": "tcpdump", "brew": "tcpdump"}, hint="interface, ex: eth0"),
    tool("ngrep", "ngrep", TRAFFIC, "Procura padrões no tráfego de rede ao vivo.", ["ngrep"], [("Texto GET na interface", "-d {target} -q GET")], kind="local", os_support=UNIX, install={"apt": "ngrep", "brew": "ngrep"}, hint="interface"),
    tool("ncat", "Ncat (Netcat)", UTILITY, "Canivete suíço de rede: conecta, escuta e transfere dados por TCP e UDP.", ["ncat", "nc", "netcat"], [("Testar uma porta (-zv)", "-zv {target} 80"), ("Ler banner HTTP", "{target} 80")], os_support=ALL, install={"apt": "ncat", "brew": "nmap", "winget": "Insecure.Nmap"}, hint=HOST),
    tool("socat", "socat", UTILITY, "Conecta e redireciona fluxos entre soquetes, arquivos e processos.", ["socat"], [("Versão", "-V")], kind="local", os_support=ALL, install={"apt": "socat", "brew": "socat", "choco": "socat"}),
    tool("curl", "curl", UTILITY, "Cliente HTTP para inspecionar cabeçalhos e respostas.", ["curl"], [("Cabeçalhos da resposta", "-sI {target}"), ("Com tempos de conexão", "-s -o NUL -w \"dns=%{time_namelookup} tcp=%{time_connect} tls=%{time_appconnect} total=%{time_total}\" {target}")], os_support=ALL, install={"apt": "curl", "brew": "curl", "winget": "cURL.cURL"}, hint=URL),
    tool("openssl", "OpenSSL", TLS, "Toolkit de criptografia e inspeção de certificados e conexões TLS.", ["openssl"], [("Certificado do servidor", "s_client -connect {target}:443 -servername {target} -brief"), ("Versão", "version -a")], os_support=ALL, install={"apt": "openssl", "brew": "openssl", "winget": "ShiningLight.OpenSSL.Light"}, hint="dominio.com"),
    tool("sslscan", "sslscan", TLS, "Lista protocolos e cifras aceitos por um servidor TLS.", ["sslscan"], [("Varredura TLS", "{target}")], os_support=UNIX, install={"apt": "sslscan", "brew": "sslscan"}, hint="dominio.com:443"),
    tool("sslyze", "SSLyze", TLS, "Análise rápida da configuração TLS, com verificação de Heartbleed e renegociação.", ["sslyze"], [("Análise completa", "{target}")], os_support=ALL, install={"pip": "sslyze", "apt": "sslyze"}, hint="dominio.com"),
    tool("testssl", "testssl.sh", TLS, "Teste completo de TLS: cifras, protocolos e vulnerabilidades conhecidas.", ["testssl.sh", "testssl"], [("Teste completo", "{target}"), ("Só vulnerabilidades", "-U {target}")], os_support=UNIX, install={"apt": "testssl.sh", "brew": "testssl"}, hint="dominio.com:443"),
    tool("binwalk", "Binwalk", FORENSICS, "Analisa e extrai firmware e arquivos embutidos em binários.", ["binwalk"], [("Procurar assinaturas", "{target}"), ("Extrair", "-e {target}")], kind="local", os_support=UNIX, install={"apt": "binwalk", "brew": "binwalk"}, hint=FILE),
    tool("foremost", "Foremost", FORENSICS, "Recupera arquivos de imagens de disco por cabeçalhos.", ["foremost"], [("Recuperar para a pasta informada", "-i {target} -o saida_foremost")], kind="local", os_support=LINUX, install={"apt": "foremost"}, hint=FILE),
    tool("strings", "strings", FORENSICS, "Extrai textos legíveis de binários.", ["strings"], [("Textos com 8+ caracteres", "-n 8 {target}")], kind="local", os_support=UNIX, install={"apt": "binutils", "brew": "binutils"}, hint=FILE),
    tool("exiftool", "ExifTool", FORENSICS, "Lê e analisa metadados de imagens, documentos e vídeos.", ["exiftool"], [("Todos os metadados", "{target}"), ("Saída JSON", "-json {target}")], kind="local", os_support=ALL, install={"apt": "libimage-exiftool-perl", "brew": "exiftool", "winget": "OliverBetz.ExifTool", "choco": "exiftool"}, hint=FILE),
    tool("sleuthkit", "The Sleuth Kit (fls)", FORENSICS, "Lista arquivos, inclusive apagados, de imagens de disco.", ["fls"], [("Listar arquivos da imagem", "-r {target}")], kind="local", os_support=ALL, install={"apt": "sleuthkit", "brew": "sleuthkit"}, hint="imagem de disco"),
    tool("volatility3", "Volatility 3", FORENSICS, "Forense de memória RAM: processos, redes e módulos a partir de um dump.", ["vol", "volatility3", "vol.py"], [("Informações do sistema", "-f {target} windows.info"), ("Lista de processos", "-f {target} windows.pslist")], kind="local", os_support=ALL, install={"pip": "volatility3", "apt": "volatility3"}, hint="arquivo de dump de memória"),
    tool("yara", "YARA", FORENSICS, "Procura padrões de malware e arquivos suspeitos por regras.", ["yara"], [("Aplicar regras ao arquivo", "{rules} {target}")], kind="local", os_support=ALL, install={"apt": "yara", "brew": "yara"}, hint=FILE),
    tool("clamscan", "ClamAV", DEFENSE, "Antivírus de linha de comando para verificar arquivos e pastas.", ["clamscan"], [("Verificar a pasta", "-r --infected {target}")], kind="local", os_support=ALL, install={"apt": "clamav", "brew": "clamav", "choco": "clamav"}, hint="pasta ou arquivo"),
    tool("lynis", "Lynis", DEFENSE, "Auditoria de segurança e hardening do próprio sistema Linux.", ["lynis"], [("Auditoria do sistema", "audit system --quick")], kind="local", os_support=UNIX, install={"apt": "lynis", "brew": "lynis"}),
    tool("rkhunter", "Rootkit Hunter", DEFENSE, "Procura rootkits, backdoors e arquivos suspeitos no sistema.", ["rkhunter"], [("Verificar", "--check --sk")], kind="local", os_support=LINUX, install={"apt": "rkhunter"}),
    tool("chkrootkit", "chkrootkit", DEFENSE, "Verifica sinais locais de rootkits.", ["chkrootkit"], [("Verificar", "")], kind="local", os_support=LINUX, install={"apt": "chkrootkit"}),
    tool("trivy", "Trivy", DEFENSE, "Scanner de vulnerabilidades em imagens de contêiner, repositórios e dependências.", ["trivy"], [("Verificar uma pasta de projeto", "fs {target}"), ("Verificar uma imagem", "image {target}")], kind="local", os_support=ALL, install={"apt": "trivy", "brew": "trivy", "choco": "trivy"}, hint="pasta ou imagem"),
)

BUILTIN = (
    tool("builtin-portscan", "Scanner de portas (nativo)", NETWORK, "Varredura TCP connect com captura de banner, escrita em Python. Funciona em qualquer sistema, sem instalar nada.", [], [("Portas comuns", "{target}")], os_support=ALL, hint=HOST),
    tool("builtin-headers", "Auditoria de cabeçalhos de segurança (nativo)", WEB, "Verifica HSTS, CSP, X-Frame-Options, cookies e outros cabeçalhos de uma página, com nota por item.", [], [("Auditar", "{target}")], os_support=ALL, hint=URL),
    tool("builtin-whois", "Whois (nativo)", RECON, "Consulta whois direto no servidor da IANA e segue o redirecionamento para o registro certo.", [], [("Consultar", "{target}")], os_support=ALL, hint="dominio.com"),
    tool("builtin-dns", "Consulta DNS (nativo)", RECON, "Resolve A, AAAA, CNAME e nome reverso de um host pelo sistema.", [], [("Resolver", "{target}")], os_support=ALL, hint="dominio.com"),
)


def all_tools():
    return list(BUILTIN) + list(EXTERNAL)
