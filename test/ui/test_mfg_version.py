"""Bootloader manufacture versions: a board's OTP names the oldest bootloader
it runs, and bootstrap refuses an older one. A board's one recovery pass must
show, in recovery.bin's own metadata, that it wrote what it was sent (#386)."""
import http.client
import time
import urllib.parse

from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait

from ui.harness.case import UITest

MFG = "/srv/rpi-sb-provisioner/manufacturing.db"
STATE = "/srv/rpi-sb-provisioner/state.db"
SERIAL = "mfgv0001"
DOCS = "https://github.com/raspberrypi/rpi-eeprom#minimum-bootloader-version-min_boot_ver"

# Runs one EEPROM pass as bootstrap does, with check_bootloader_mfg_version,
# clear_recovery_metadata and verify_recovery_pass from the installed
# rpi-sb-common.sh, against a stand-in rpiboot that prints what it was asked
# to serve and leaves {metadata}, as recovery.bin would; a board in its
# bootloader's RPIBOOT leaves none. Bootstrap's own log, die and record_state
# print instead. Under set -e, as bootstrap is.
CHECK = r"""
set -e
. /usr/bin/rpi-sb-common.sh
W=$(mktemp -d)
RPI_SB_WORKDIR=$W METADATA_DIR=$W/meta MFG_VERSIONS=$W/mfg-versions MFG_VERSION_CACHE=$W/cache
BOARD_MFG_VER="" STATE_PREFIX=BOOTSTRAP
TARGET_DEVICE_SERIAL={serial} TARGET_DEVICE_PATH=/dev/bus/usb/001/009 TARGET_USB_PATH=1-1
BOOTLOADER_UPDATE_IMAGE=/usr/lib/firmware/raspberrypi/bootloader-2712/default/pieeprom-2026-09-12.bin
PROVISION_FAILURE_FLAG=$W/permanent
mkdir -p "$METADATA_DIR" "$MFG_VERSION_CACHE"
{remembered}
# Left by an earlier pass, or by another board on this USB device number.
printf '{{\n\t"EEPROM_UPDATE": "success",\n\t"SECURE_BOOT_PROVISION": "success"\n}}\n' > "$METADATA_DIR/stale.json"
log() {{ echo "LOG: $*"; }}
die() {{ echo "DIE: $* [reason=$PROVISION_FAILED_REASON permanent=$PROVISION_FAILURE_PERMANENT]"; exit 3; }}
record_state() {{ echo "STATE: $2"; }}
timeout_fatal_secs() {{ shift; "$@"; }}
rpiboot() {{
    echo "RPIBOOT: $(ls "$4" | tr '\n' ' ')| $(tr '\n' ';' < "$4/config.txt")"
    {write}
}}
S=$W/serve
mkdir -p "$S"
printf 'program_pubkey=1\nbootloader_allow_mfg_downgrade=1\nset_reboot_order=0x3\nrecovery_reboot=1\n' > "$S/config.txt"
echo code > "$S/bootcode5.bin"
echo sig > "$S/pieeprom.sig"
{image}
trap 'echo "VERSIONS: $(tr "\n" ";" < $MFG_VERSIONS 2>/dev/null)"; echo "CACHE: $(cat $MFG_VERSION_CACHE/* 2>/dev/null)"; echo "CONFIG: $(tr "\n" ";" < $S/config.txt)"; rm -rf $W' EXIT
check_bootloader_mfg_version "$S"
clear_recovery_metadata
rpiboot -j "$METADATA_DIR" -d "$S" -p "$TARGET_USB_PATH"
verify_recovery_pass "$S"
echo PASSED
"""


def metadata(serial, board, eeprom="success", key="success"):
    """What recovery.bin reports: HARDWARE_INFO carries the version."""
    fields = [f'"USER_SERIAL_NUM": "{serial}"']
    if board is not None:
        fields.append(f'"HARDWARE_INFO": "{board << 16:08x}"')
    if eeprom is not None:
        fields.append(f'"EEPROM_UPDATE": "{eeprom}"')
    if key is not None:
        fields.append(f'"SECURE_BOOT_PROVISION": "{key}"')
    body = ",\\n\\t".join(f.replace('"', '\\"') for f in fields)
    return f'printf "{{\\n\\t{body}\\n}}\\n" > "$2/board.json"'


def image(version):
    """A pieeprom.bin declaring MFG_VER: version, or none for an old image."""
    if version is None:
        return 'printf "\\0BUILD_TIMESTAMP=1\\0" > "$S/pieeprom.bin"'
    return f'printf "\\0MFG_VER: {version}\\0" > "$S/pieeprom.bin"'


class BootstrapCheck(UITest):
    sign_in_first = False

    def run_check(self, board, served, serial=SERIAL, remembered=None, no_image=False,
                  eeprom="success", key="success", recovery_ran=True):
        script = CHECK.format(
            serial=serial,
            write=metadata(serial, board, eeprom, key) if recovery_ran else ":",
            image="" if no_image else image(served),
            remembered=f"echo {remembered} > $MFG_VERSION_CACHE/{serial}" if remembered is not None else "")
        return self.station.sh(script, check=False)

    def passes(self, out):
        return [l for l in out.splitlines() if l.startswith("RPIBOOT:")]

    def test_one_pass_serves_everything_at_once(self):
        out = self.run_check(board=2, served=3)
        self.assertIn("PASSED", out)
        self.assertEqual(["RPIBOOT: bootcode5.bin config.txt pieeprom.bin pieeprom.sig | "
                          "program_pubkey=1;set_reboot_order=0x3;recovery_reboot=1;"], self.passes(out))
        self.assertIn("VERSIONS: board_mfg_version=2;bootloader_mfg_version=3;", out)
        self.assertIn("CACHE: 2", out)

    def test_an_older_bootloader_is_refused_after_its_first_pass(self):
        out = self.run_check(board=2, served=1, eeprom="failed")
        self.assertIn("needs bootloader manufacture version 2 or later", out)
        self.assertIn("pieeprom-2026-09-12.bin, is version 1", out)
        self.assertIn("reason=bootloader-too-old permanent=1", out)
        self.assertEqual(1, out.count("STATE: BOOTSTRAP-ABORTED"), "recorded once")
        self.assertIn("LOG: This board needs", out)
        self.assertNotIn("PASSED", out)
        self.assertIn("CACHE: 2", out, "so its next run is refused before any pass")

    def test_equal_versions_go_ahead(self):
        self.assertIn("PASSED", self.run_check(board=1, served=1))

    def test_an_image_from_before_versions_counts_as_none(self):
        out = self.run_check(board=1, served=None)
        self.assertIn("is version 0", out)
        self.assertNotIn("PASSED", out)
        self.assertIn("PASSED", self.run_check(board=0, served=None))

    def test_a_board_that_does_not_say_goes_ahead(self):
        out = self.run_check(board=None, served=1)
        self.assertIn("PASSED", out)
        self.assertIn("not checked", out)
        self.assertIn("VERSIONS: board_mfg_version=;bootloader_mfg_version=1;", out)
        self.assertIn("CACHE: \n", out + "\n", "an unknown version is not remembered")

    def test_a_remembered_version_is_refused_before_any_pass(self):
        out = self.run_check(board=0, served=2, remembered=3)
        self.assertEqual([], self.passes(out))
        self.assertIn("as read before", out)
        self.assertIn("needs bootloader manufacture version 3", out)
        self.assertIn("reason=bootloader-too-old permanent=1", out)

    def test_a_device_path_is_not_remembered_as_a_serial(self):
        out = self.run_check(board=2, served=2, serial="/dev/bus/usb/001/009")
        self.assertIn("PASSED", out)
        self.assertIn("CACHE: \n", out + "\n")

    def test_nothing_to_write_means_nothing_to_check(self):
        out = self.run_check(board=9, served=None, no_image=True, eeprom=None)
        self.assertIn("PASSED", out)
        self.assertIn("VERSIONS: \n", out + "\n")

    def test_the_downgrade_override_is_never_sent(self):
        out = self.run_check(board=1, served=1)
        self.assertIn("CONFIG: program_pubkey=1;set_reboot_order=0x3;recovery_reboot=1;", out)

    def test_a_board_in_its_bootloaders_rpiboot_wrote_nothing(self):
        # The earlier pass's metadata is still there; it must not count.
        out = self.run_check(board=0, served=3, recovery_ran=False)
        self.assertIn("LOG: The board did not run recovery.bin", out, "the reason reaches the device's log")
        self.assertIn("reason=recovery-not-run permanent=", out)
        self.assertEqual(1, out.count("STATE: BOOTSTRAP-ABORTED"), "recorded once")
        self.assertNotIn("permanent=1", out, "connecting it again can work")
        self.assertIn("STATE: BOOTSTRAP-ABORTED", out)
        self.assertNotIn("PASSED", out)

    def test_an_eeprom_update_not_reported_fails(self):
        for eeprom in ("failed", None):
            out = self.run_check(board=0, served=3, eeprom=eeprom)
            self.assertIn("did not report the EEPROM update as written", out, eeprom)
            self.assertIn("reason=recovery-failed", out, eeprom)

    def test_a_key_not_reported_fails(self):
        out = self.run_check(board=0, served=3, key="failed")
        self.assertIn("did not report the customer key as written (SECURE_BOOT_PROVISION: failed)", out)
        self.assertIn("reason=recovery-failed", out)

    def test_mfg_ver_is_read_before_hardware_info(self):
        out = self.station.sh(r"""
            . /usr/bin/rpi-sb-common.sh
            J=$(mktemp)
            printf '{\n\t"HARDWARE_INFO": "00050000",\n\t"MFG_VER": "4"\n}\n' > $J
            echo "both=$(board_mfg_version $J)"
            printf '{\n\t"HARDWARE_INFO": "00051234"\n}\n' > $J
            echo "hardware=$(board_mfg_version $J)"
            printf '{\n\t"HARDWARE_INFO": "zz"\n}\n' > $J
            echo "bad=[$(board_mfg_version $J)]"
            printf 'xMFG_VER: 7\0' > $J
            echo "embedded=$(bootloader_image_mfg_version $J)"
            rm -f $J
        """)
        self.assertIn("both=4", out)
        self.assertIn("hardware=5", out)
        self.assertIn("bad=[]", out)
        self.assertIn("embedded=0", out, "MFG_VER: must start a string, as strings(1) shows it")


class Records(UITest):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.station.sql(MFG, f"""
            delete from devices where serial='{SERIAL}';
            insert into devices(boardname,serial,eth_mac,wifi_mac,bt_mac,mmc_size,mmc_cid,rpi_duid,
              board_revision,processor,memory,manufacturer,secure,mfg_version,bootloader_mfg_version) values
              ('CM5','{SERIAL}','','','',0,'','','','','','',0,2,3);""")
        cls.station.sql(STATE, f"""
            delete from devices where serial='{SERIAL}';
            insert into devices(serial,endpoint,state,image,ip_address,board_type) values
              ('{SERIAL}','3-9','PROVISIONER-FINISHED','','','18');""")
        cls.station.sh(f"mkdir -p /var/log/rpi-sb-provisioner/{SERIAL} && printf "
                       f"'board_mfg_version=2\\nbootloader_mfg_version=3\\n' "
                       f"> /var/log/rpi-sb-provisioner/{SERIAL}/mfg-versions")

    @classmethod
    def tearDownClass(cls):
        cls.station.sql(MFG, f"delete from devices where serial='{SERIAL}';")
        cls.station.sql(STATE, f"delete from devices where serial='{SERIAL}';")
        cls.station.sh(f"rm -rf /var/log/rpi-sb-provisioner/{SERIAL}")
        super().tearDownClass()

    def test_the_upgrade_adds_the_columns(self):
        columns = self.station.sh(f"sqlite3 {MFG} 'pragma table_info(devices);' | cut -d'|' -f2").split()
        self.assertIn("mfg_version", columns)
        self.assertIn("bootloader_mfg_version", columns)

    def test_the_manufacturing_page_shows_both(self):
        self.b.get("/manu-db")
        self.b.wait_text("table", SERIAL, timeout=20)
        headers = [h.text for h in self.b.all("thead th")]
        self.assertIn("Bootloader MFG Version", headers)
        self.assertIn("Board MFG Version", headers)
        for h in self.b.all("thead th a"):
            self.assertEqual(DOCS, h.get_attribute("href"))
        self.assertEqual(2, len(self.b.all("thead th a")))
        status, body = self.b.fetch("/api/v2/manufacturing?limit=200")
        mine = [d for d in body if d.get("serial") == SERIAL]
        self.assertEqual(1, len(mine), body)
        self.assertEqual(("2", "3"), (mine[0]["mfg_version"], mine[0]["bootloader_mfg_version"]))
        self.assertClean()

    def test_the_device_page_says_which_bootloader_it_got(self):
        self.b.get(f"/devices/{SERIAL}")
        self.assertEqual("manufacture version 3; the board accepts 2 or later",
                         self.b.el("#info-mfg-versions").text)
        self.assertEqual(DOCS, self.b.el("#info-mfg-versions-docs").get_attribute("href"))
        self.assertClean()

    def test_a_viewer_who_has_not_signed_in_does_not_see_it(self):
        u = urllib.parse.urlsplit(self.b.base)
        c = http.client.HTTPConnection(u.hostname, u.port, timeout=30)
        self.station.set_config(RPI_SB_PROVISIONER_PUBLIC_DASHBOARD="1")
        time.sleep(1)
        c.request("GET", f"/devices/{SERIAL}", headers={"Accept": "text/html"})
        r = c.getresponse()
        page = r.read().decode(errors="replace")
        self.assertEqual(200, r.status)
        self.assertNotIn("info-mfg-versions", page)

    def test_the_firmware_list_gives_each_image_its_version(self):
        self.station.set_config(RPI_DEVICE_FAMILY="5")
        status, body = self.b.fetch("/options/firmware/list")
        self.assertEqual(200, status, body)
        if not body.get("firmwareList"):
            self.skipTest("no bootloader-2712 firmware on the station")
        for fw in body["firmwareList"]:
            want = self.station.sh(f". /usr/bin/rpi-sb-common.sh; bootloader_image_mfg_version {fw['filepath']}").strip()
            self.assertEqual(int(want), fw["mfgVersion"], fw["filepath"])
        self.b.get("/options/get")
        self.b.click("#firmware-expand-btn")
        self.b.wait_text("#firmware-list", "manufacture version", timeout=20)
        links = self.b.all("#firmware-list .mfg-version-link")
        self.assertEqual(len(body["firmwareList"]), len(links))
        self.assertEqual(DOCS, links[0].get_attribute("href"))
        # Following the link leaves the release notes alone.
        self.b.d.execute_script("arguments[0].addEventListener('click', e => e.preventDefault());", links[0])
        links[0].click()
        self.assertEqual([], self.b.all("#firmware-list .firmware-item.viewing"))
        self.b.click("#firmware-list .firmware-item")
        # The release notes, once fetched, redraw the pane: wait for them.
        WebDriverWait(self.b.d, 20).until(lambda d: "Loading" not in d.find_element(By.ID, "firmware-notes").text)
        self.assertIn("about manufacture versions", self.b.el("#firmware-mfg-version").text)
        hrefs = [a.get_attribute("href") for a in self.b.all("#firmware-mfg-version a")]
        self.assertEqual([DOCS, "https://github.com/raspberrypi/rpi-eeprom/blob/master/firmware-2712/versions.txt"], hrefs)
        self.assertClean()
