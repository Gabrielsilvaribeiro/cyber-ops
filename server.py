"""CYBER//OPS single-operator security workspace. Python 3.10+, stdlib."""
import argparse, collections, datetime as dt, hashlib, hmac, http.client, ipaddress, json, os, re, secrets, socket, ssl, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
ROOT=Path(__file__).resolve().parent
MAX=2_000_000
CTX=ssl.create_default_context()

def now(): return dt.datetime.now(dt.timezone.utc).isoformat()
def domain(x):
    if not isinstance(x,str): raise ValueError('Informe um domínio.')
    x=x.strip().rstrip('.').encode('idna').decode('ascii').lower()
    if len(x)>253 or '.' not in x or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',p) for p in x.split('.')) or x.split('.')[-1].isdigit(): raise ValueError('Use um domínio público, sem URL, porta ou caminho.')
    return x

def public_ip(x):
    a=ipaddress.ip_address(x)
    return a.is_global and not (a.is_multicast or a.is_reserved or a.is_loopback or a.is_link_local or a.is_unspecified or getattr(a,'ipv4_mapped',None) or getattr(a,'sixtofour',None) or getattr(a,'teredo',None))

def resolve_public(host):
    ips=list(dict.fromkeys(r[4][0] for r in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)))
    if not ips or not all(public_ip(i) for i in ips): raise ValueError('Destino não público ou resolução mista bloqueada.')
    return ips[0]

class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self,host,ip): super().__init__(host,443,timeout=8,context=CTX); self.ip=ip
    def connect(self):
        raw=socket.create_connection((self.ip,443),self.timeout)
        try: self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except Exception: raw.close(); raise

def fetch_json(url):
    u=urllib.parse.urlsplit(url)
    if u.scheme!='https' or u.username or u.password or u.port not in (None,443) or not u.hostname: raise ValueError('Fonte HTTPS inválida.')
    c=PinnedHTTPS(u.hostname,resolve_public(u.hostname))
    try:
        c.request('GET',(u.path or '/')+('?' + u.query if u.query else ''),headers={'Accept':'application/json, application/rdap+json','User-Agent':'CyberOps/1.0'})
        r=c.getresponse()
        if r.status!=200: raise ValueError(f'Fonte externa respondeu HTTP {r.status}; redirecionamentos não são seguidos.')
        body=r.read(MAX+1)
        if len(body)>MAX: raise ValueError('Resposta externa excede o limite.')
        return json.loads(body)
    finally: c.close()

def dns_lookup(d):
    host=domain(d.get('target','')); kind=d.get('type','A')
    if kind not in ('A','AAAA','MX','NS','TXT','CNAME','SOA','CAA','DNSKEY','DS'): raise ValueError('Tipo DNS inválido.')
    url='https://dns.google/resolve?'+urllib.parse.urlencode({'name':host,'type':kind})
    raw=fetch_json(url)
    return {'alvo':host,'tipo':kind,'status_dns':raw.get('Status'),'dnssec_validado':raw.get('AD',False),'respostas':raw.get('Answer',[]),'autoridade':raw.get('Authority',[]),'fonte':url,'observacao':'Status 0 sem respostas significa ausência de registro desse tipo, não falha geral.'}

def rdap_lookup(d):
    host=domain(d.get('target','')); tld=host.split('.')[-1]
    registry=fetch_json('https://data.iana.org/rdap/dns.json')
    urls=next((u for keys,u in registry['services'] if tld in keys),[])
    base=next((u for u in urls if u.startswith('https://')),None)
    if not base: raise ValueError('Não há serviço RDAP HTTPS listado pela IANA para este TLD.')
    url=base.rstrip('/')+'/domain/'+host; raw=fetch_json(url)
    return {'alvo':host,'nome':raw.get('ldhName'),'status':raw.get('status',[]),'eventos':raw.get('events',[]),'nameservers':[n.get('ldhName') for n in raw.get('nameservers',[])],'dnssec':raw.get('secureDNS',{}),'registrador_handles':[e.get('handle') for e in raw.get('entities',[]) if 'registrar' in e.get('roles',[])],'fonte':url,'bootstrap':'https://data.iana.org/rdap/dns.json','observacao':'Informe o domínio registrado, não um subdomínio. Dados pessoais de contatos não são coletados.'}

def header_findings(headers):
    h={k.lower():v for k,v in headers.items()}; findings=[]
    for key,label,advice in [('strict-transport-security','HSTS','Defina HSTS após confirmar HTTPS em toda a aplicação.'),('content-security-policy','CSP','Configure CSP adequada ao conteúdo, testando antes de aplicar.'),('x-content-type-options','MIME sniffing','Considere X-Content-Type-Options: nosniff.'),('referrer-policy','Referrer','Defina uma política explícita conforme a necessidade.'),('permissions-policy','Permissões','Restrinja recursos de navegador que não são necessários.')]:
        if key not in h: findings.append({'controle':label,'estado':'revisar','evidencia':'Cabeçalho ausente','recomendacao':advice})
        else: findings.append({'controle':label,'estado':'presente','evidencia':h[key],'recomendacao':'Presença não garante configuração correta.'})
    if 'x-frame-options' not in h and not re.search(r'(?:^|;)\s*frame-ancestors\s+',h.get('content-security-policy',''),re.I): findings.append({'controle':'Clickjacking','estado':'revisar','evidencia':'Nenhuma proteção explícita encontrada','recomendacao':'Considere CSP frame-ancestors conforme a necessidade.'})
    return findings

def audit(d):
    if d.get('authorized') is not True: raise ValueError('Confirme que o domínio é seu ou que possui autorização.')
    host=domain(d.get('target',''))
    if os.environ.get('RENDER')=='true' or os.environ.get('CYBER_OPS_CLOUD')=='1':
        allowed={x.strip().lower() for x in os.environ.get('CYBER_OPS_AUDIT_DOMAINS','').split(',') if x.strip()}
        if host not in allowed: raise ValueError('Domínio não cadastrado pelo administrador para auditoria autorizada.')
    ip=resolve_public(host); c=PinnedHTTPS(host,ip)
    try:
        c.connect(); cert=c.sock.getpeercert(); tls=c.sock.version(); cipher=c.sock.cipher(); der=c.sock.getpeercert(binary_form=True)
        c.request('HEAD','/',headers={'User-Agent':'CyberOps/1.0','Accept':'*/*','Connection':'close'})
        r=c.getresponse(); headers={k.lower():v for k,v in r.getheaders() if k.lower() in ('strict-transport-security','content-security-policy','content-security-policy-report-only','x-content-type-options','referrer-policy','permissions-policy','x-frame-options','content-type','server')}
        return {'alvo':host,'ip_conectado':ip,'http_status':r.status,'tls':tls,'cifra':cipher[0],'certificado':{'inicio':cert.get('notBefore'),'expiracao':cert.get('notAfter'),'sha256':hashlib.sha256(der).hexdigest(),'dias_restantes':int((ssl.cert_time_to_seconds(cert['notAfter'])-time.time())//86400)},'cabecalhos':headers,'achados':header_findings(headers),'fonte':'https://'+host+'/ (HEAD, sem redirecionamentos)','observacao':'Certificado validado pela cadeia e nome. Ausência de header é uma recomendação contextual, não prova de vulnerabilidade. Apenas a resposta inicial é analisada; não é pentest.'}
    finally: c.close()

def analyze_log(d):
    s=d.get('text','')
    if not isinstance(s,str) or not s.strip() or len(s)>200_000: raise ValueError('Cole entre 1 e 200.000 caracteres de log.')
    counts=collections.Counter(); examples={}; ips=collections.Counter(); lines=s.splitlines()
    rules={'falha_autenticacao':r'failed password|authentication failure|invalid user|logon failure|login failed|\b4625\b','acesso_negado':r'access denied|permission denied|\b403\b|\b401\b','erro_servidor':r'\b50[0-4]\b|internal server error','alerta_seguranca':r'\b(malware|quarantine|blocked threat|intrusion detected)\b'}
    for n,line in enumerate(lines,1):
        for key,pat in rules.items():
            if re.search(pat,line,re.I): counts[key]+=1; examples.setdefault(key,[]); examples[key].append(n) if len(examples[key])<15 else None
        for addr in re.findall(r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])',line):
            try: ips[str(ipaddress.ip_address(addr))]+=1
            except ValueError: pass
    return {'linhas':len(lines),'sha256_texto':hashlib.sha256(s.encode()).hexdigest(),'indicadores':[{'categoria':k,'ocorrencias':counts[k],'linhas_exemplo':examples.get(k,[])} for k in rules],'ips_mencionados':ips.most_common(30),'fonte':'Texto fornecido pelo operador, processado no servidor','observacao':'Correspondências heurísticas, não confirmação de incidente. IP citado não significa atacante. Nenhum log é persistido pelo servidor.'}

ROUTES={'dns':dns_lookup,'rdap':rdap_lookup,'audit':audit,'logs':analyze_log}
TOKEN=os.environ.get('CYBER_OPS_TOKEN') or secrets.token_urlsafe(24)
LOCK=threading.Lock(); RATE=collections.deque(); SEM=threading.BoundedSemaphore(4)
class Handler(BaseHTTPRequestHandler):
    server_version='CyberOps'; sys_version=''
    def log_message(self,*args): pass
    def send(self,status,body,ctype='application/json; charset=utf-8'):
        if not isinstance(body,bytes): body=json.dumps(body,ensure_ascii=False).encode()
        self.send_response(status); self.send_header('Content-Type',ctype); self.send_header('Content-Length',str(len(body))); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('X-Frame-Options','DENY'); self.send_header('Referrer-Policy','no-referrer'); self.send_header('Permissions-Policy','camera=(), microphone=(), geolocation=()'); self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"); self.end_headers(); self.wfile.write(body)
    def host_ok(self):
        host=self.headers.get('Host','').lower(); return host in self.server.allowed_hosts
    def do_GET(self):
        if self.path=='/health': return self.send(200,{'status':'ok'})
        if not self.host_ok(): return self.send(403,{'error':'Host bloqueado.'})
        assets={'/':('index.html','text/html; charset=utf-8'),'/style.css':('style.css','text/css; charset=utf-8'),'/app.js':('app.js','text/javascript; charset=utf-8')}
        if self.path in assets:
            name,typ=assets[self.path]; return self.send(200,(ROOT/name).read_bytes(),typ)
        return self.send(404,{'error':'Não encontrado.'})
    def do_POST(self):
        if not self.host_ok(): return self.send(403,{'error':'Host bloqueado.'})
        if self.headers.get('Origin') not in (None,'http://'+self.headers.get('Host',''),'https://'+self.headers.get('Host','')): return self.send(403,{'error':'Origem bloqueada.'})
        if not hmac.compare_digest(self.headers.get('Authorization','').encode(), ('Bearer '+TOKEN).encode()): return self.send(401,{'error':'Token inválido. Consulte o administrador.'})
        route=self.path.removeprefix('/api/')
        if not self.path.startswith('/api/') or route not in ROUTES: return self.send(404,{'error':'Ferramenta não encontrada.'})
        if self.headers.get('Content-Type','').split(';')[0]!='application/json': return self.send(415,{'error':'Envie JSON.'})
        try:
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=MAX: raise ValueError('Tamanho inválido.')
            self.connection.settimeout(10); payload=json.loads(self.rfile.read(n))
            if not isinstance(payload,dict): raise ValueError('Objeto JSON esperado.')
        except Exception: return self.send(400,{'error':'Entrada inválida.'})
        with LOCK:
            t=time.monotonic()
            while RATE and RATE[0]<t-60: RATE.popleft()
            if len(RATE)>=30: return self.send(429,{'error':'Limite de 30 operações por minuto.'})
            RATE.append(t)
        if not SEM.acquire(blocking=False): return self.send(429,{'error':'Servidor ocupado.'})
        try: self.send(200,{'status':'executado','horario_utc':now(),'resultado':ROUTES[route](payload)})
        except (ValueError,UnicodeError) as e: self.send(400,{'error':str(e)[:300],'horario_utc':now()})
        except (OSError,http.client.HTTPException) as e: self.send(502,{'error':'Falha de rede/TLS: '+str(e)[:200],'horario_utc':now()})
        except Exception: self.send(502,{'error':'Não foi possível interpretar a resposta da fonte.','horario_utc':now()})
        finally: SEM.release()

def main():
    p=argparse.ArgumentParser(); p.add_argument('--port',type=int,default=8787); a=p.parse_args()
    host='127.0.0.1'
    cloud=os.environ.get('RENDER')=='true' or os.environ.get('CYBER_OPS_CLOUD')=='1'
    if cloud:
        if not os.environ.get('CYBER_OPS_TOKEN') or len(TOKEN)<32: p.error('Configure CYBER_OPS_TOKEN com pelo menos 32 caracteres aleatórios.')
        if not os.environ.get('RENDER_EXTERNAL_HOSTNAME'): p.error('RENDER_EXTERNAL_HOSTNAME ausente.')
        host='0.0.0.0'; a.port=int(os.environ.get('PORT','10000'))
    server=ThreadingHTTPServer((host,a.port),Handler); server.allowed_hosts={f'{host}:{a.port}'}
    if cloud:
        server.allowed_hosts.add(os.environ['RENDER_EXTERNAL_HOSTNAME'].lower())
        print('CYBER//OPS iniciado na nuvem (token não exibido).',flush=True)
    else:
        server.allowed_hosts.add(f'localhost:{a.port}')
        print(f'CYBER//OPS: http://{host}:{a.port}\nToken: {TOKEN}',flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()
if __name__=='__main__': main()
