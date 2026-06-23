import cv2
import numpy as np
from collections import deque

# HSV ranges tuned for the sorting-station setup:
#   - red paper = the FLOOR / work surface
#   - blue 3D-printed arm with a gripper "mouth"
#   - white (and, later, other coloured) balls fed in by the assembly line.

# ---------------------------------------------------------------------------
# SORTING RULES  —  this is the "business logic" knob.
# Map a ball colour to the side the gripper should drop it on.
# Add more colours here to extend the sorter (e.g. "blue": "LEFT").
# ---------------------------------------------------------------------------
SORT_RULES = {
    "green": "RIGHT",
    "blue":  "LEFT",
}
DEFAULT_SIDE = "RIGHT"   # used for any colour not listed above

# HSV ranges per ball colour. The detector looks for ANY of these on the floor
# and then classifies each blob by the colour mask that covers its centre.
# Each colour maps to a list of (lower, upper) ranges (some colours wrap hue).
BALL_COLORS = {
    # Pale yellow-green ball. Widen/narrow against your lighting if it misses
    # the ball or grabs the background (H≈30-90 covers yellow-green to green).
    "green":  [(np.array([30,  45,  60]), np.array([80, 255, 255]))],
    # Pale/light blue ball. Saturation is capped BELOW the arm's blue (the arm
    # uses S>=120) so the blue 3D-printed arm isn't mistaken for a ball, and the
    # high V floor drops the darker arm too. Tune S/V if it misses the ball or
    # starts grabbing the arm/background.
    "blue":   [(np.array([82,  25, 150]), np.array([128, 115, 255]))],
    # --- examples for future colours (tune, then add to SORT_RULES) ---
    # "white":  [(np.array([0,   0, 200]),  np.array([179, 60, 255]))],
    # "red":    [(np.array([0,  120, 80]),  np.array([10,  255, 255])),
    #            (np.array([170,120, 80]),  np.array([179, 255, 255]))],
}

# Red FLOOR wraps around hue=0, so two sub-ranges.
RED_LOWER_1 = np.array([0,   110, 70])
RED_UPPER_1 = np.array([10,  255, 255])
RED_LOWER_2 = np.array([170, 110, 70])
RED_UPPER_2 = np.array([179, 255, 255])

# Blue 3D-printed arm.
BLUE_LOWER = np.array([95,  120, 60])
BLUE_UPPER = np.array([130, 255, 255])


def _largest_contour(mask, min_area):
    contours, _ = cv2.findContours(mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    if not contours:
        return None
    largest = max(contours, key=cv2.contourArea)
    if cv2.contourArea(largest) < min_area:
        return None
    return largest


def _clean(mask, k=5, iters=2):
    kernel = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (k, k))
    mask = cv2.morphologyEx(mask, cv2.MORPH_OPEN,  kernel, iterations=1)
    mask = cv2.morphologyEx(mask, cv2.MORPH_CLOSE, kernel, iterations=iters)
    return mask


def _skeletonize(mask):
    """Morphological skeleton. Returns a uint8 image (0 / 255)."""
    skel = np.zeros_like(mask)
    img = mask.copy()
    elem = cv2.getStructuringElement(cv2.MORPH_CROSS, (3, 3))
    # Cap iterations so a stray fat blob can't hang the loop.
    for _ in range(200):
        opened = cv2.morphologyEx(img, cv2.MORPH_OPEN, elem)
        temp = cv2.subtract(img, opened)
        eroded = cv2.erode(img, elem)
        skel = cv2.bitwise_or(skel, temp)
        img = eroded
        if cv2.countNonZero(img) == 0:
            break
    return skel


# 8-neighbour counting kernel for endpoint detection (center weighted 10).
_NEIGHBOR_KERNEL = np.array([[1, 1, 1],
                             [1, 10, 1],
                             [1, 1, 1]], dtype=np.uint8)


def _skeleton_endpoints(skel):
    """Return list of (x, y) endpoints (skeleton pixels with exactly 1 neighbour)."""
    sk = (skel > 0).astype(np.uint8)
    filt = cv2.filter2D(sk, -1, _NEIGHBOR_KERNEL)
    # center==1 contributes 10, each neighbour contributes 1 → 11 = endpoint.
    ys, xs = np.where(filt == 11)
    return list(zip(xs.tolist(), ys.tolist()))


def _farthest_geodesic(skel, start_xy):
    """BFS along the skeleton from start; return point with the largest hop distance."""
    sk = (skel > 0)
    H, W = sk.shape
    dist = -np.ones((H, W), dtype=np.int32)
    sx, sy = start_xy
    if not (0 <= sx < W and 0 <= sy < H and sk[sy, sx]):
        return None, 0
    dist[sy, sx] = 0
    q = deque([(sx, sy)])
    best = (sx, sy)
    best_d = 0
    while q:
        x, y = q.popleft()
        d = dist[y, x]
        if d > best_d:
            best_d = d
            best = (x, y)
        for dy in (-1, 0, 1):
            for dx in (-1, 0, 1):
                if dx == 0 and dy == 0:
                    continue
                nx, ny = x + dx, y + dy
                if 0 <= nx < W and 0 <= ny < H and sk[ny, nx] and dist[ny, nx] < 0:
                    dist[ny, nx] = d + 1
                    q.append((nx, ny))
    return best, best_d


class SortStationTracker:
    """Detects the red FLOOR, the blue arm + gripper mouth, and coloured balls.

    The business logic is colour-based sorting: each detected ball is tagged
    with a colour and the side (LEFT/RIGHT) the gripper should drop it on,
    according to SORT_RULES.
    """

    def __init__(self):
        self.floor_box   = None  # (x,y,w,h) of the red work surface
        self.arm_center  = None  # centroid of the blue mass (base area)
        self.arm_gripper = None  # gripper tip / "mouth" (auto-detected OR template)
        # Template tracking — set by calibrate_gripper(); drives arm_gripper.
        self._gripper_template = None
        self._gripper_last = None
        self._gripper_search_radius = 90
        self.gripper_conf = 0.0
        # Each ball: {"pos": (cx,cy), "r": r, "color": name, "side": "LEFT"/"RIGHT"}
        self.balls = []

    # ---------- floor detection ----------
    def _detect_floor(self, hsv):
        red_mask = cv2.inRange(hsv, RED_LOWER_1, RED_UPPER_1) | \
                   cv2.inRange(hsv, RED_LOWER_2, RED_UPPER_2)
        red_mask = _clean(red_mask, k=7, iters=2)
        red_c = _largest_contour(red_mask, min_area=3000)
        self.floor_box = cv2.boundingRect(red_c) if red_c is not None else None
        return red_mask

    # ---------- arm / gripper-mouth detection ----------
    def _detect_arm(self, hsv):
        blue_mask = cv2.inRange(hsv, BLUE_LOWER, BLUE_UPPER)
        # Aggressive cleaning so wires / specular highlights don't survive.
        blue_mask = _clean(blue_mask, k=7, iters=3)
        arm_c = _largest_contour(blue_mask, min_area=2000)
        if arm_c is None:
            self.arm_center = None
            self.arm_gripper = None
            return blue_mask
        M = cv2.moments(arm_c)
        if M["m00"] == 0:
            self.arm_center = None
            self.arm_gripper = None
            return blue_mask

        cx_arm = int(M["m10"] / M["m00"])
        cy_arm = int(M["m01"] / M["m00"])
        self.arm_center = (cx_arm, cy_arm)

        # If the user has calibrated the gripper, the template tracker drives
        # arm_gripper from the colour frame — skip the (expensive) skeleton.
        if self._gripper_template is not None:
            return blue_mask

        # Gripper-tip estimate — skeleton-based (follows the kinematic chain so
        # the elbow corner can't masquerade as the gripper/mouth).
        x, y, w, h = cv2.boundingRect(arm_c)
        base_x = x + w // 2
        base_y = y + h - 1  # inside the bbox

        arm_only = np.zeros_like(blue_mask)
        cv2.drawContours(arm_only, [arm_c], -1, 255, thickness=cv2.FILLED)

        # Downsample for speed — skeletonization is O(image).
        scale = 0.5
        small = cv2.resize(arm_only, (0, 0), fx=scale, fy=scale,
                           interpolation=cv2.INTER_NEAREST)
        skel = _skeletonize(small)
        endpoints = _skeleton_endpoints(skel)

        self.arm_gripper = None
        if endpoints:
            sbx, sby = int(base_x * scale), int(base_y * scale)
            # Base endpoint: closest skeleton endpoint to the bbox base.
            base_ep = min(endpoints,
                          key=lambda p: (p[0] - sbx) ** 2 + (p[1] - sby) ** 2)
            tip, hops = _farthest_geodesic(skel, base_ep)
            if tip is not None and hops > 5:
                self.arm_gripper = (int(tip[0] / scale), int(tip[1] / scale))

        # Fallback if skeleton was degenerate.
        if self.arm_gripper is None:
            self.arm_gripper = self.arm_center

        return blue_mask

    # ---------- ball detection + colour classification ----------
    def _detect_balls(self, hsv):
        self.balls = []
        # Build one mask per colour, plus a combined mask for contour finding.
        masks = {}
        combined = None
        for name, ranges in BALL_COLORS.items():
            m = None
            for lo, hi in ranges:
                part = cv2.inRange(hsv, lo, hi)
                m = part if m is None else (m | part)
            m = _clean(m, k=5, iters=1)
            masks[name] = m
            combined = m if combined is None else (combined | m)
        if combined is None:
            return None

        contours, _ = cv2.findContours(combined, cv2.RETR_EXTERNAL,
                                       cv2.CHAIN_APPROX_SIMPLE)
        for c in contours:
            area = cv2.contourArea(c)
            if area < 150 or area > 8000:
                continue
            (x, y), r = cv2.minEnclosingCircle(c)
            cx, cy, r = int(x), int(y), int(r)
            if r < 6:
                continue
            # circularity filter: balls are round
            perim = cv2.arcLength(c, True)
            if perim == 0:
                continue
            circularity = 4 * np.pi * area / (perim * perim)
            if circularity < 0.55:
                continue
            color = self._classify(masks, cx, cy)
            side = SORT_RULES.get(color, DEFAULT_SIDE)
            self.balls.append({"pos": (cx, cy), "r": r,
                               "color": color, "side": side})
        return combined

    @staticmethod
    def _classify(masks, cx, cy):
        """Decide a ball's colour by which colour mask covers its centre."""
        for name, m in masks.items():
            if 0 <= cy < m.shape[0] and 0 <= cx < m.shape[1] and m[cy, cx]:
                return name
        # Fallback: whichever mask has the most pixels in a small patch.
        best_name, best_count = None, 0
        for name, m in masks.items():
            patch = m[max(0, cy - 5):cy + 6, max(0, cx - 5):cx + 6]
            cnt = int((patch > 0).sum())
            if cnt > best_count:
                best_name, best_count = name, cnt
        return best_name or next(iter(BALL_COLORS), "white")

    # ---------- main update ----------
    def update(self, frame):
        hsv = cv2.cvtColor(frame, cv2.COLOR_BGR2HSV)
        self._detect_floor(hsv)
        self._detect_arm(hsv)
        self._track_gripper(frame)
        self._detect_balls(hsv)

    # ---------- gripper calibration ----------
    def calibrate_gripper(self, frame, click_x, click_y, half=16):
        """Snapshot a patch around the click and use it as the gripper template."""
        H, W = frame.shape[:2]
        x0 = max(0, click_x - half); x1 = min(W, click_x + half + 1)
        y0 = max(0, click_y - half); y1 = min(H, click_y + half + 1)
        if x1 - x0 < 6 or y1 - y0 < 6:
            return False
        self._gripper_template = frame[y0:y1, x0:x1].copy()
        self._gripper_last = (click_x, click_y)
        self.arm_gripper = (click_x, click_y)
        self.gripper_conf = 1.0
        return True

    def clear_gripper_calibration(self):
        self._gripper_template = None
        self._gripper_last = None
        self.gripper_conf = 0.0

    def _track_gripper(self, frame):
        """Template-match the gripper inside a small window around its last
        known position. Updates arm_gripper if confidence is high enough."""
        if self._gripper_template is None or self._gripper_last is None:
            return
        H, W = frame.shape[:2]
        th, tw = self._gripper_template.shape[:2]
        lx, ly = self._gripper_last
        sw = self._gripper_search_radius
        x0 = max(0, lx - sw)
        y0 = max(0, ly - sw)
        x1 = min(W, lx + sw + tw)
        y1 = min(H, ly + sw + th)
        roi = frame[y0:y1, x0:x1]
        if roi.shape[0] < th or roi.shape[1] < tw:
            return
        res = cv2.matchTemplate(roi, self._gripper_template, cv2.TM_CCOEFF_NORMED)
        _, max_val, _, max_loc = cv2.minMaxLoc(res)
        self.gripper_conf = float(max_val)
        if max_val > 0.45:
            nx = x0 + max_loc[0] + tw // 2
            ny = y0 + max_loc[1] + th // 2
            self._gripper_last = (nx, ny)
            self.arm_gripper = (nx, ny)
        # On low confidence we keep the last known gripper position (coasting).

    # ---------- sorting helpers ----------
    def ball_at_mouth(self, point, radius=130):
        """The ball currently presented to the gripper mouth.

        If we know where the gripper is, that's the nearest ball within `radius`.
        Otherwise we assume the topmost ball (the assembly line feeds in toward
        the arm) is the one being presented.
        """
        if not self.balls:
            return None
        if point is not None:
            px, py = point
            best, best_d = None, radius * radius
            for b in self.balls:
                bx, by = b["pos"]
                d = (bx - px) ** 2 + (by - py) ** 2
                if d < best_d:
                    best, best_d = b, d
            return best
        return min(self.balls, key=lambda b: b["pos"][1])

    # ---------- drawing ----------
    def draw(self, frame):
        if self.floor_box is not None:
            x, y, w, h = self.floor_box
            cv2.rectangle(frame, (x, y), (x + w, y + h), (60, 60, 220), 2)
            cv2.putText(frame, "FLOOR (red)", (x + 4, y + 20),
                        cv2.FONT_HERSHEY_SIMPLEX, 0.55, (60, 60, 220), 2)

        for b in self.balls:
            cx, cy = b["pos"]
            r = max(10, b["r"])
            cv2.circle(frame, (cx, cy), r, (60, 200, 60), 2)
            cv2.circle(frame, (cx, cy), 3, (60, 200, 60), -1)
            cv2.putText(frame, f"{b['color']} -> {b['side']}",
                        (cx - 30, cy - r - 6),
                        cv2.FONT_HERSHEY_SIMPLEX, 0.5, (60, 200, 60), 2)

        if self.arm_center is not None:
            cv2.circle(frame, self.arm_center, 8, (255, 80, 80), 1)
            cv2.putText(frame, "arm", (self.arm_center[0] + 10,
                                       self.arm_center[1] - 6),
                        cv2.FONT_HERSHEY_SIMPLEX, 0.45, (255, 80, 80), 1)
        if self.arm_gripper is not None:
            cv2.drawMarker(frame, self.arm_gripper, (255, 80, 255),
                           cv2.MARKER_CROSS, 18, 2)
            tag = "MOUTH"
            if self._gripper_template is not None:
                tag += f" ({self.gripper_conf:.2f})"
            cv2.putText(frame, tag,
                        (self.arm_gripper[0] + 10, self.arm_gripper[1] - 8),
                        cv2.FONT_HERSHEY_SIMPLEX, 0.5, (255, 80, 255), 2)


def _inside_box(x, y, box):
    bx, by, bw, bh = box
    return bx <= x <= bx + bw and by <= y <= by + bh
