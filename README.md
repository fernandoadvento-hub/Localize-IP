# Localize IP cyber12
Instalação
Linux (Debian/Ubuntu/Kali):

bash



sudo apt update && sudo apt install -y python3 python3-pip
pip3 install requests phonenumbers
python3 geophone.py --help
Termux (Android):

bash



pkg update && pkg upgrade
pkg install -y python
pip install requests phonenumbers
python geophone.py --help
No Termux, dê permissão de internet normalmente já vem liberada. Se quiser rodar de qualquer pasta: chmod +x geophone.py e mv geophone.py $PREFIX/bin/.

Uso
bash



# Geolocalizar um IP (ou domínio — resolve automaticamente)
python3 geophone.py --ip 8.8.8.8
python3 geophone.py --ip exemplo.com.br

# Validar número + operadora (offline, grátis)
python3 geophone.py --phone +5511999999999

# Com checagem de status via API (mais precisa) — chave grátis no numverify.com
python3 geophone.py --phone +5511999999999 --apikey SUA_CHAVE

# Processamento em lote (linhas com IP, domínio ou número)
python3 geophone.py --file alvos.txt --apikey SUA_CHAVE

# Sem argumentos: mostra seu próprio IP público e localização
python3 geophone.py
Sobre a precisão do "número ativo"


Método	O que informa	Custo
Offline (libphonenumber)	Se o número existe num range de numeração ativo + operadora (dados por região)	Grátis, sem chave
numverify / AbstractAPI	valid + tipo de linha + operadora via base da operadora	Grátis (250 req/mês)
HLR lookup (hlrlookup.com etc.)	Status real na rede da operadora (ativo/desligado/roaming)	Pago por consulta
Ou seja: a checagem offline indica se o número está atribuído a um range ativo (bom filtro inicial), a API gratuita já dá um status de "válido/ativo" confiável o suficiente para triagem, e o HLR lookup é o padrão ouro para confirmação em tempo real — o --apikey aceita qualquer provedor que exponha o mesmo formato, então dá para adaptar.

Detalhe prático para o Brasil: números começando com 9 (11 dígitos) são celulares com a nova numeração; a libphonenumber atualizada já cobre os ranges das operadoras Vivo, Claro, TIM, Oi, etc. Rode pip install -U phonenumbers periodicamente para manter a base atualizada.
