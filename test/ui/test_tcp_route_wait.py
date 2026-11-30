"""In split mode a board can reach its flash before its address is up; the
provisioner gives the TCP route a bounded time before flashing over USB."""

from ui.harness.case import UITest

# await_tcp_flash_route from the installed common script, with a clock that
# sleep advances and a find_tcp_route that answers from the {route_at}th try.
HARNESS = r"""
eval "$(sed -n '/^await_tcp_flash_route() {/,/^}/p' /usr/bin/rpi-sb-common.sh)"
log() { echo "LOG: $*"; }
NOW=1000
date() { echo "$NOW"; }
sleep() { NOW=$((NOW + $1)); }
TRIES=0
find_tcp_route() {
    TRIES=$((TRIES + 1))
    TCP_SPEC=""
    [ "{route_at}" -gt 0 ] && [ "$TRIES" -ge "{route_at}" ] && TCP_SPEC="tcp:fd00::2"
    return 0
}
TCP_DATA_PLANE_ONLY="{split}"
FASTBOOT_TCP_FLASH_SPECIFIER="{have}"
FASTBOOT_TCP_ROUTE_WAIT="{wait}"
await_tcp_flash_route
echo "ROUTE=$FASTBOOT_TCP_FLASH_SPECIFIER TRIES=$TRIES WAITED=$((NOW - 1000))"
"""


class TcpRouteWait(UITest):
    sign_in_first = False

    def wait(self, split="yes", have="", wait="15", route_at=0):
        script = HARNESS
        for key, value in (("split", split), ("have", have), ("wait", wait),
                           ("route_at", str(route_at))):
            script = script.replace("{" + key + "}", value)
        return self.station.sh(script, check=False)

    def test_a_route_that_comes_up_is_used(self):
        out = self.wait(route_at=3)
        self.assertIn("ROUTE=tcp:fd00::2 TRIES=3 WAITED=6", out)

    def test_no_route_falls_back_to_usb_within_the_budget(self):
        out = self.wait()
        self.assertIn("ROUTE= ", out)
        self.assertIn("WAITED=15", out)
        self.assertIn("flashing over USB", out)

    def test_no_wait_without_split_mode_or_with_a_route_or_at_zero(self):
        for kwargs in ({"split": "no"}, {"have": "tcp:fd00::9"}, {"wait": "0"}):
            out = self.wait(**kwargs)
            self.assertIn("TRIES=0 WAITED=0", out, kwargs)
