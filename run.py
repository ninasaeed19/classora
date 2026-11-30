from dotenv import load_dotenv
from werkzeug.serving import WSGIRequestHandler

load_dotenv()

from app import create_app


class SecureRequestHandler(WSGIRequestHandler):
    def version_string(self):
        return "Classora"


app = create_app()

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5001,
        debug=False,
        ssl_context=("certs/cert.pem", "certs/key.pem"),
        request_handler=SecureRequestHandler
    )