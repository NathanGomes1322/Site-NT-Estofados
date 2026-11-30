import subprocess,os,tempfile,time,urllib.request,urllib.error,json
with tempfile.TemporaryDirectory() as d:
 p=subprocess.Popen(['node','server.js'],env={**os.environ,'DATA_DIR':d,'PORT':'38991','ADMIN_PASSWORD':'test-password-123','SESSION_SECRET':'x'*64,'COOKIE_SECURE':'false'})
 try:
  time.sleep(1)
  def req(path,body=None,cookie=None):
   h={'Content-Type':'application/json'};h.update({'Cookie':cookie} if cookie else {})
   try:r=urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:38991'+path,data=json.dumps(body).encode() if body is not None else None,headers=h))
   except urllib.error.HTTPError as e:r=e
   return r.code,r.headers,r.read()
  assert req('/api/admin')[0]==401
  code,h,_=req('/api/login',{'password':'test-password-123'});assert code==200; c=h['Set-Cookie'].split(';')[0]
  assert req('/api/admin',cookie=c)[0]==200
  assert req('/api/reviews',{'name':'Teste','message':'Atendimento excelente','rating':5,'consent':'on'})[0]==201
  assert b'Atendimento excelente' in req('/api/public')[2]
  assert req('/api/reviews',{'name':'Teste 2','message':'Atendimento ruim','rating':1,'consent':'on'})[0]==201
  assert b'Atendimento ruim' in req('/api/public')[2]
  assert req('/api/logout',{},c)[0]==200
  assert req('/api/admin',cookie=c)[0]==401
  for i in range(4):assert req('/api/login',{'password':'wrong'})[0]==401
  assert req('/api/login',{'password':'wrong'})[0]==429
  assert req('/healthz')[0]==200
  print('PASS: auth, logout, immediate publication, rate limit, health')
 finally:p.terminate();p.wait()
