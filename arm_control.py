"""Serial bridge to the FRDM-MCXN947 robot arm (teleop firmware).

Sends single-character commands over the MCU-Link VCom port — the same keys the
firmware's teleop demo accepts:
    base     a = right   d = left
    gripper  g = toggle full open <-> close

The pick-and-place runs in a background thread so the OpenCV loop stays live.

NOTE: a COM port is exclusive — CLOSE the VS Code Serial Monitor before running
this, or the port can't be opened here.
"""
import threading
import time

try:
    import serial  # pyserial:  pip install pyserial
except ImportError:
    serial = None


class ArmController:
    def __init__(self, port="COM5", baud=115200, turn_steps=10,
                 jog_settle=0.25, grip_settle=0.7, base_settle=1.3):
        self.turn_steps  = turn_steps    # (kept for compatibility; no longer used)
        self.jog_settle  = jog_settle
        self.grip_settle = grip_settle   # wait after each gripper toggle (s)
        self.base_settle = base_settle   # wait after a full base swing (R/L/M)
        self.busy = False
        self._lock = threading.Lock()
        self.ser = None

        if serial is None:
            print("[Arm] pyserial not installed (pip install pyserial) -> vision-only.")
            return
        try:
            self.ser = serial.Serial(port, baud, timeout=0.1)
            time.sleep(0.3)              # let the port settle
            print(f"[Arm] connected on {port} @ {baud} baud")
        except Exception as e:
            self.ser = None
            print(f"[Arm] could not open {port} ({e}) -> vision-only.")
            print("[Arm] (Close the VS Code Serial Monitor — the COM port is exclusive.)")

    # --- low-level: send one key, wait for the move, echo the firmware's reply ---
    def _send(self, key, settle):
        if self.ser is None:
            print(f"[Arm] (no serial) {key}")
            time.sleep(settle)
            return
        self.ser.write(key.encode())     # firmware reads ONE char at a time
        time.sleep(settle)               # pace sends so the MCU keeps up
        try:
            reply = self.ser.read(256).decode(errors="ignore").strip()
            if reply:
                print(f"[Arm] {reply}")
        except Exception:
            pass

    # --- the pick-and-place, run in a worker thread ---
    def _run(self, side):
        try:
            print(f"[Arm] SORT -> {side}: grab, swing to extreme, drop, recenter")
            self._send("g", self.grip_settle)                       # 1) close = GRAB
            self._send("R" if side == "RIGHT" else "L",             # 2) base to FULL extreme
                       self.base_settle)                            #    R = 180 (right), L = 0 (left)
            self._send("g", self.grip_settle)                       # 3) open = DROP
            self._send("M", self.base_settle)                       # 4) base back to center (90)
            print("[Arm] done")
        finally:
            self.busy = False

    def sort_ball(self, side):
        """Start one grab->turn->drop if idle. Returns True if it was started."""
        with self._lock:
            if self.busy:
                return False
            self.busy = True
        threading.Thread(target=self._run, args=(side,), daemon=True).start()
        return True

    def close(self):
        if self.ser is not None:
            try:
                self.ser.close()
            except Exception:
                pass
