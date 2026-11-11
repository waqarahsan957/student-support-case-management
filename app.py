"""Start the web app:  python app.py   then open http://127.0.0.1:5000"""
from support import create_app

app = create_app()

if __name__ == "__main__":
    # debug=False on purpose: the debugger would expose source code and allow
    # remote code execution if it were ever reachable by someone else.
    app.run(host="127.0.0.1", port=5000, debug=False)
