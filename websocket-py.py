#!/usr/bin/env python3
"""WebSocket server (RFC 6455)."""
import socket,hashlib,base64,struct,threading,argparse
MAGIC="258EAFA5-E914-47DA-95CA-5AB5DC11BE5B"
def handshake(conn):
    req=conn.recv(4096).decode();headers={}
    for line in req.split("\r\n")[1:]:
        if ": " in line: k,v=line.split(": ",1);headers[k]=v
    key=headers.get("Sec-WebSocket-Key","")
    accept=base64.b64encode(hashlib.sha1((key+MAGIC).encode()).digest()).decode()
    resp=f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    conn.send(resp.encode())
def read_frame(conn):
    h=conn.recv(2);
    if len(h)<2: return None
    opcode=h[0]&0xF;masked=h[1]&0x80;length=h[1]&0x7F
    if length==126: length=struct.unpack(">H",conn.recv(2))[0]
    elif length==127: length=struct.unpack(">Q",conn.recv(8))[0]
    mask=conn.recv(4) if masked else None
    data=conn.recv(length)
    if mask: data=bytes(b^mask[i%4] for i,b in enumerate(data))
    return opcode,data
def send_frame(conn,data,opcode=1):
    frame=bytes([0x80|opcode]);b=data.encode() if isinstance(data,str) else data
    if len(b)<126: frame+=bytes([len(b)])
    elif len(b)<65536: frame+=bytes([126])+struct.pack(">H",len(b))
    else: frame+=bytes([127])+struct.pack(">Q",len(b))
    conn.send(frame+b)
def main():
    p=argparse.ArgumentParser();p.add_argument("-p","--port",type=int,default=8765)
    a=p.parse_args();srv=socket.socket();srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    srv.bind(("127.0.0.1",a.port));srv.listen(5);print(f"WebSocket on :{a.port}")
    while True:
        conn,addr=srv.accept();print(f"Client: {addr}");handshake(conn)
        while True:
            frame=read_frame(conn)
            if not frame or frame[0]==8: break
            print(f"Recv: {frame[1].decode()}");send_frame(conn,f"Echo: {frame[1].decode()}")
        conn.close()
if __name__=="__main__": main()
