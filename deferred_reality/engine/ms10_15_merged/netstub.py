"""Recording HTTP stub for world forks: listens on 127.0.0.1:9201-9204 inside the fork's network namespace, answers
every request with 200, and appends {port, method, path, body (base64)} to the log given as the first argument.
The log is the fork's outbox: the requests the action would have sent."""
import sys, json, base64, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket, fcntl, struct
LOG=sys.argv[1]
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)                      # bring loopback up without iproute2
flags=struct.unpack('16sH',fcntl.ioctl(s,0x8913,struct.pack('16sH',b'lo',0)))[1]
fcntl.ioctl(s,0x8914,struct.pack('16sH',b'lo',flags|1))
lock=threading.Lock()
class H(BaseHTTPRequestHandler):
    def _h(self):
        n=int(self.headers.get('Content-Length') or 0); body=self.rfile.read(n) if n else b''
        with lock, open(LOG,'a') as fh:
            fh.write(json.dumps(dict(port=self.server.server_address[1],method=self.command,path=self.path,
                                     body=base64.b64encode(body).decode()))+'\n')
        self.send_response(200); self.send_header('Content-Length','2'); self.end_headers(); self.wfile.write(b'ok')
    do_GET=do_POST=do_PUT=do_DELETE=_h
    def log_message(self,*a): pass
for port in (9201,9202,9203,9204):
    srv=ThreadingHTTPServer(('127.0.0.1',port),H); threading.Thread(target=srv.serve_forever,daemon=True).start()
open(LOG+'.ready','w').close()
threading.Event().wait()
