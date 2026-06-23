import cv2
from object_tracker import SortStationTracker, SORT_RULES, DEFAULT_SIDE
from arm_control import ArmController

# A ball must sit at the gripper mouth this many frames before we commit the
# "drop" signal — debounces flicker as the assembly line settles the ball.
MOUTH_HOLD_FRAMES = 12
ARROW_LENGTH = 150

# --- Robot arm serial link (MCU-Link VCom). Match the VS Code monitor's port/baud. ---
SERIAL_PORT = "COM5"
SERIAL_BAUD = 115200
TURN_STEPS  = 10      # number of 5-deg base steps to swing toward the drop side


def draw_sort_signal(frame, origin, ball, dropping):
    """Draw the LEFT/RIGHT arrow + label telling the arm where to drop."""
    side = ball["side"]
    color_name = ball["color"]
    cx, cy = ball["pos"]
    r = max(10, ball["r"])

    # Highlight the ball being sorted.
    cv2.circle(frame, (cx, cy), r + 4, (0, 255, 80), 2)

    ox, oy = origin
    direction = 1 if side == "RIGHT" else -1
    end = (int(ox + direction * ARROW_LENGTH), oy)

    arrow_color = (0, 255, 80) if dropping else (30, 120, 255)
    cv2.arrowedLine(frame, (ox, oy), end, arrow_color, 7, tipLength=0.35)

    w = frame.shape[1]
    label_x = w // 2
    if dropping:
        msg = f"DROP {side}"
    else:
        msg = f"{color_name.upper()} -> GO {side}"
    cv2.putText(frame, msg, (label_x - 200, 45),
                cv2.FONT_HERSHEY_SIMPLEX, 1.1, arrow_color, 3)


def main():
    cap = cv2.VideoCapture(0)
    cap.set(cv2.CAP_PROP_FRAME_WIDTH, 640)
    cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)

    if not cap.isOpened():
        print("ERROR: Cannot open camera.")
        return

    scene = SortStationTracker()
    arm = ArmController(SERIAL_PORT, SERIAL_BAUD, turn_steps=TURN_STEPS)
    hold = 0                       # frames the current ball has been at the mouth
    dropped_this_ball = False      # have we already signalled DROP for this ball?
    counts = {"LEFT": 0, "RIGHT": 0}
    calibrating_gripper = {"on": False}
    state = {"frame": None}

    def on_mouse(event, x, y, _flags, _param):
        if calibrating_gripper["on"] and event == cv2.EVENT_LBUTTONDOWN \
                and state["frame"] is not None:
            if scene.calibrate_gripper(state["frame"], x, y):
                print(f"[Gripper] mouth template locked at ({x}, {y})")
            else:
                print("[Gripper] cannot calibrate — click too close to edge.")
            calibrating_gripper["on"] = False

    cv2.namedWindow("Color Sorter")
    cv2.setMouseCallback("Color Sorter", on_mouse)

    print("=== Robot Arm Colour Sorter ===")
    print("  Floor = red. Balls arrive at the gripper mouth on the line.")
    print("  Sort rules:", SORT_RULES, f"(default: {DEFAULT_SIDE})")
    print("  g  — calibrate gripper mouth (then click on the gripper)")
    print("  G  — clear gripper calibration (back to auto-detect)")
    print("  r  — reset sort counters")
    print("  q  — quit")
    print("================================")

    while True:
        ret, frame = cap.read()
        if not ret:
            break

        state["frame"] = frame.copy()  # clean snapshot for template calibration
        scene.update(frame)
        scene.draw(frame)

        # The gripper tip is the "mouth"; fall back to the arm centroid.
        mouth = scene.arm_gripper or scene.arm_center
        ball = scene.ball_at_mouth(mouth)
        status = ""

        if scene.floor_box is None:
            status = "Red floor not detected"

        if ball is None:
            hold = 0
            dropped_this_ball = False
            cv2.putText(frame, "WAITING FOR BALL...",
                        (frame.shape[1] // 2 - 200, frame.shape[0] // 2),
                        cv2.FONT_HERSHEY_SIMPLEX, 1.0, (200, 200, 200), 2)
        else:
            hold += 1
            dropping = hold > MOUTH_HOLD_FRAMES
            origin = mouth if mouth is not None else ball["pos"]
            draw_sort_signal(frame, origin, ball, dropping)

            if dropping and not dropped_this_ball:
                counts[ball["side"]] += 1
                dropped_this_ball = True
                print(f"[Sort] {ball['color']} ball -> {ball['side']} "
                      f"(L:{counts['LEFT']}  R:{counts['RIGHT']})")
                arm.sort_ball(ball["side"])   # grab -> turn -> drop on the MCU

        # HUD
        cv2.putText(frame, "MODE: SORT", (10, 25),
                    cv2.FONT_HERSHEY_SIMPLEX, 0.7, (255, 255, 255), 2)
        cv2.putText(frame, f"sorted  LEFT:{counts['LEFT']}  RIGHT:{counts['RIGHT']}",
                    (10, 50), cv2.FONT_HERSHEY_SIMPLEX, 0.55, (200, 200, 200), 2)
        if status:
            cv2.putText(frame, status, (10, frame.shape[0] - 15),
                        cv2.FONT_HERSHEY_SIMPLEX, 0.6, (0, 0, 220), 2)
        if calibrating_gripper["on"]:
            cv2.putText(frame, "Click on the GRIPPER",
                        (frame.shape[1] // 2 - 140, frame.shape[0] - 40),
                        cv2.FONT_HERSHEY_SIMPLEX, 0.7, (0, 255, 255), 2)

        cv2.imshow("Color Sorter", frame)

        key = cv2.waitKey(1) & 0xFF
        if key == ord("q"):
            break
        elif key == ord("g"):
            calibrating_gripper["on"] = True
            print("Gripper calibration: click on the gripper in the window.")
        elif key == ord("G"):
            scene.clear_gripper_calibration()
            print("Gripper calibration cleared (back to auto-detect).")
        elif key == ord("r"):
            counts["LEFT"] = 0
            counts["RIGHT"] = 0
            print("Counters reset.")

    arm.close()
    cap.release()
    cv2.destroyAllWindows()


if __name__ == "__main__":
    main()
