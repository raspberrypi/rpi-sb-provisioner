"""Deferred flash writes are used only when fastbootd says it has them, asked of
the USB control session; and a split-mode flash over TCP is switched on,
committed and switched off over USB, the only session that outlives it."""

from ui.harness.case import UITest

# probe_flash_pipeline and fastboot_flash from the installed common script.
# fastboot is a function answering as {answer} says and recording each call;
# the timeout wrappers just run what they are given.
HARNESS = r"""
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
eval "$(sed -n '/^probe_flash_pipeline() {/,/^}/p; /^fastboot_flash() {/,/^}/p; /^flash_timeout_for() {/,/^}/p' /usr/bin/rpi-sb-common.sh)"
FLASH_ASSUMED_RATE_BYTES=5767168
FLASH_TIMEOUT_BASE=120
log() { echo "LOG: $*"; }
timeout() { shift 3; "$@"; }
timeout_nonfatal_secs() { shift; "$@"; }
timeout_fatal_secs() { shift; "$@"; }
FASTBOOT_CONTROL_TIMEOUT=30
FASTBOOT_DEVICE_SPECIFIER="{control}"
fastboot() {
    echo "$*" >> "$W/asked"
    case "{answer}" in
        FAIL) echo "getvar:rpi-flash-pipeline FAILED (remote: 'Unknown variable')" >&2 ;;
        *) printf 'rpi-flash-pipeline: %s\r\nFinished. Total time: 0.001s\n' "{answer}" >&2 ;;
    esac
    return 0
}
{body}
echo "FLASH_PIPELINE=$FLASH_PIPELINE"
[ -e "$W/asked" ] && sed 's/^/ASKED /' "$W/asked"
"""

USB = "e462ebd76b1d1c93"
TCP = "tcp:2a00:1098:3142:1f:8aa2:9eff:fe4d:e3ea"


class FlashPipelineProbe(UITest):
    sign_in_first = False

    def run_harness(self, answer, body, control=USB):
        script = (HARNESS.replace("{answer}", answer).replace("{control}", control)
                  .replace("{body}", body))
        return self.station.sh(script, check=False)

    def probe(self, answer, control=USB):
        return self.run_harness(answer, "probe_flash_pipeline", control)

    def test_a_device_without_the_variable_is_not_used_deferred(self):
        out = self.probe("FAIL")
        self.assertIn("FLASH_PIPELINE=0", out)
        self.assertIn("does not offer", out)

    def test_supported_or_enabled_turns_it_on(self):
        for answer in ("supported", "enabled"):
            self.assertIn("FLASH_PIPELINE=1", self.probe(answer), answer)

    def test_any_other_answer_leaves_it_off(self):
        for answer in ("", "maybe", "supported-ish"):
            self.assertIn("FLASH_PIPELINE=0", self.probe(answer), repr(answer))

    def test_the_probe_asks_the_usb_control_session(self):
        out = self.probe("supported")
        self.assertIn(f"ASKED -s {USB} getvar rpi-flash-pipeline", out)

    def test_network_only_control_is_never_asked(self):
        out = self.probe("supported", control=TCP)
        self.assertIn("FLASH_PIPELINE=0", out)
        self.assertNotIn("ASKED", out)

    def flash(self, flash_to):
        return self.run_harness("supported", f"""
            probe_flash_pipeline
            : > "$W/asked"
            head -c 4096 /dev/zero > "$W/image"
            fastboot_flash "{flash_to}" mapper/cryptroot "$W/image"
        """)

    def asked(self, out):
        return [line[len("ASKED "):] for line in out.splitlines() if line.startswith("ASKED ")]

    def test_a_tcp_flash_is_switched_on_committed_and_off_over_usb(self):
        calls = self.asked(self.flash(TCP))
        self.assertEqual(len(calls), 4, calls)
        self.assertEqual(calls[0], f"-s {USB} oem flash-pipeline on")
        self.assertTrue(calls[1].startswith(f"-s {TCP} flash mapper/cryptroot "), calls[1])
        self.assertEqual(calls[2], f"-s {USB} oem flash-commit")
        self.assertEqual(calls[3], f"-s {USB} oem flash-pipeline off")

    def test_a_usb_flash_uses_the_one_session(self):
        calls = self.asked(self.flash(USB))
        self.assertEqual(len(calls), 4)
        for call in calls:
            self.assertTrue(call.startswith(f"-s {USB} "), call)
