"""rec.py OUT COLS ROWS KEYS_JSON -- cmd...   Records a command in a pty with real timestamps. KEYS: [[seconds, text], ...]"""
import sys, os, pty, time, json, select, struct, fcntl, termios
out, cols, rows, keys = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), json.loads(sys.argv[4]); cmd = sys.argv[6:]
pid, fd = pty.fork()
if pid == 0:
    time.sleep(.1); os.execvp(cmd[0], cmd)
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('HHHH', rows, cols, 0, 0)); t0 = time.time() + .1; ev = []
LIM = float(os.environ.get('LIM', 90))
while True:
    if time.time() - t0 > LIM: os.kill(pid, 9); print('killed at limit'); break
    if keys and time.time() - t0 >= keys[0][0]: os.write(fd, keys.pop(0)[1].encode())
    if select.select([fd], [], [], .01)[0]:
        try: d = os.read(fd, 65536)
        except OSError: break
        if not d: break
        ev.append([round(time.time() - t0, 4), d.decode('utf-8', 'replace')])
_, st = os.waitpid(pid, 0)
json.dump({'cmd': cmd, 'cols': cols, 'rows': rows, 'exit': os.waitstatus_to_exitcode(st), 'seconds': round(time.time() - t0, 3), 'events': ev}, open(out, 'w'))
print(' '.join(cmd), '=>', round(time.time() - t0, 3), 's')
