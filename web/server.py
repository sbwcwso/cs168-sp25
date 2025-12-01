from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
import socket

class IPv6HTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6

if __name__ == "__main__":
    server_address = ('::', 80)  # IPv6通配地址和端口
    httpd = IPv6HTTPServer(server_address, SimpleHTTPRequestHandler)
    print("Serving HTTP on IPv6 at :: port 8000 ...")
    httpd.serve_forever()
