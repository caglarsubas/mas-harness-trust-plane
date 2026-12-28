package r12helpers

known if http.send({"method": "GET", "url": "http://192.0.2.10:18080/r12", "timeout": "200ms"}).status_code == 200
