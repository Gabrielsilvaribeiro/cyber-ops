import unittest, json, threading, urllib.request, urllib.error
from unittest.mock import patch
import server
class Tests(unittest.TestCase):
    def test_domain(self):
        self.assertEqual(server.domain('ExAmple.org.'),'example.org')
        for x in ['localhost','127.0.0.1','https://example.org','example.org:80','a..org','a.org/path']:
            with self.subTest(x=x),self.assertRaises(ValueError):server.domain(x)
    def test_private(self):
        for x in ['127.0.0.1','192.168.1.1','10.0.0.1','169.254.169.254','::1','::ffff:8.8.8.8','224.0.0.1','100.64.0.1','2002:0808:0808::1']:
            self.assertFalse(server.public_ip(x),x)
        self.assertTrue(server.public_ip('8.8.8.8'))
    def test_mixed_dns(self):
        with patch('server.socket.getaddrinfo',return_value=[(0,0,0,'',('8.8.8.8',443)),(0,0,0,'',('127.0.0.1',443))]):
            with self.assertRaises(ValueError):server.resolve_public('example.org')
    def test_dns_parser(self):
        with patch('server.fetch_json',return_value={'Status':0,'AD':True,'Answer':[{'data':'192.0.2.1'}]}) as mock:
            v=server.dns_lookup({'target':'example.org','type':'A'});self.assertEqual(v['respostas'][0]['data'],'192.0.2.1');self.assertIn('dns.google/resolve',mock.call_args.args[0])
    def test_rdap_parser(self):
        with patch('server.fetch_json',side_effect=[{'services':[[['org'],['https://rdap.example.org/']]]},{'ldhName':'example.org','entities':[{'roles':['registrant'],'handle':'private'},{'roles':['registrar'],'handle':'registrar'}]}]):
            v=server.rdap_lookup({'target':'example.org'});self.assertEqual(v['registrador_handles'],['registrar']);self.assertNotIn('private',str(v))
    def test_audit_permission(self):
        with self.assertRaises(ValueError):server.audit({'target':'example.org'})
    def test_cloud_audit_allowlist(self):
        with patch.dict('os.environ',{'CYBER_OPS_CLOUD':'1','CYBER_OPS_AUDIT_DOMAINS':''}):
            with self.assertRaises(ValueError):server.audit({'target':'example.org','authorized':True})
    def test_headers(self):
        v=server.header_findings({'content-security-policy':"default-src 'self'; frame-ancestors 'none'"});self.assertFalse(any(x['controle']=='Clickjacking' for x in v));self.assertTrue(any(x['controle']=='HSTS' and x['estado']=='revisar' for x in v))
    def test_logs(self):
        v=server.analyze_log({'text':'Failed password from 192.0.2.1\n403 permission denied\n500 internal server error\n999.1.1.1'});self.assertEqual(v['linhas'],4);self.assertEqual(v['indicadores'][0]['ocorrencias'],1);self.assertEqual(v['ips_mencionados'],[('192.0.2.1',1)])
    def test_http(self):
        s=server.ThreadingHTTPServer(('127.0.0.1',0),server.Handler); host='127.0.0.1:'+str(s.server_port);s.allowed_hosts={host};t=threading.Thread(target=s.serve_forever,daemon=True);t.start()
        try:
            base='http://'+host
            with urllib.request.urlopen(base) as r:self.assertIn(b'CYBER//OPS',r.read());self.assertIn('frame-ancestors',r.headers['Content-Security-Policy'])
            def req(token,origin=None):
                headers={'Content-Type':'application/json','Authorization':'Bearer '+token}
                if origin:headers['Origin']=origin
                return urllib.request.Request(base+'/api/logs',data=b'{"text":"failed password"}',headers=headers)
            with self.assertRaises(urllib.error.HTTPError) as e:urllib.request.urlopen(req('wrong'))
            self.assertEqual(e.exception.code,401)
            with self.assertRaises(urllib.error.HTTPError) as e:urllib.request.urlopen(req(server.TOKEN,'https://other.example'))
            self.assertEqual(e.exception.code,403)
            with urllib.request.urlopen(req(server.TOKEN)) as r:self.assertEqual(json.load(r)['resultado']['indicadores'][0]['ocorrencias'],1)
        finally:s.shutdown();s.server_close();t.join()
if __name__=='__main__':unittest.main()
