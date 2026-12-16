import os
import sys

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from dashboard.app import app, start_background_collector

if __name__ == "__main__":
    start_background_collector()
    app.run(host="127.0.0.1", port=5000, debug=False)
