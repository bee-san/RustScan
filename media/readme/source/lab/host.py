"""Harmless throwaway services for the RustScan film. argv: http title, status, then port=banner ..."""
import sys, socket, threading, http.server
title, status, *extra = sys.argv[1:]
class H(http.server.BaseHTTPRequestHandler):
    server_version = 'w7'; sys_version = ''
    def do_GET(self):
        b = f'<!doctype html><title>{title}</title><h1>{title}</h1>'.encode()
        self.send_response(int(status)); self.send_header('Content-Type', 'text/html'); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    do_HEAD = do_GET
    def log_message(self, *a): pass
def banner(port, text):
    s = socket.create_server(('0.0.0.0', port), backlog=256)
    while True:
        try:
            c, _ = s.accept(); text and c.sendall(text.encode() + b'\r\n'); c.close()
        except OSError: pass
for e in extra:
    p, _, t = e.partition('='); threading.Thread(target=banner, args=(int(p), t), daemon=True).start()
http.server.ThreadingHTTPServer(('0.0.0.0', 80), H).serve_forever()
