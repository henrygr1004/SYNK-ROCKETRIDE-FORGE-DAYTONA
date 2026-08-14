import os
from flask import Flask, request
from markupsafe import escape

app = Flask(__name__)
DOCS_DIR = "/var/documents"

@app.route("/read")
def read_file():
    filename = request.args.get("filename")
    safe_name = os.path.basename(filename)
    path = os.path.join(DOCS_DIR, safe_name)
    with open(path) as f:
        return escape(f.read())

if __name__ == "__main__":
    app.run()