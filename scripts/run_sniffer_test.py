import queue
from capture.sniffer import start_sniffer
import threading
import time

q = queue.Queue()
t = threading.Thread(target=start_sniffer, args=(q,), daemon=True)
t.start()

try:
    while True:
        while not q.empty():
            pkt = q.get()
            print(pkt)
        time.sleep(1)
except KeyboardInterrupt:
    print("Stopping sniffer...")
