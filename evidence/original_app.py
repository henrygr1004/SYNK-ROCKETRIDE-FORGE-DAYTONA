import os
from flask import Flask, request

app = Flask(__name__)
DOCS_DIR = "/var/documents"

@app.route("/read")
def read_file():
    filename = request.args.get("filename")
    path = os.path.join(DOCS_DIR, filename)
    with open(path) as f:
        return f.read()

if __name__ == "__main__":
    app.run()
