You are fixing exactly one security finding in a Python file. Do not do anything else.

Finding:
- Rule: Path Traversal
- Line: 11
- Detail: m

File (app.py):
```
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
```

Fix only this vulnerability. Preserve all existing behavior, function names, variable names, and code structure that isn't required to change to fix the flagged issue. Do not refactor, do not rename anything, do not add improvements, comments, or error handling beyond what's needed for the fix. Do not add or remove imports unless strictly necessary for the fix.

Return the complete corrected file content only. No explanation, no markdown code fences, no diff — just the raw Python source that will replace the file verbatim.