from icepick import smb_enum
from icepick.credentials import Credential

_SHARES = ("\n\tSharename       Type      Comment\n"
           "\t---------       ----      -------\n"
           "\tADMIN$          Disk      Remote Admin\n"
           "\tIPC$            IPC       Remote IPC\n"
           "\tNETLOGON        Disk      Logon server share \n"
           "\tData            Disk      \n")
_LS = ("  .                                   D        0  Wed Oct  7 00:40:13 2026\n"
       "  ..                                  D        0  Wed Oct  7 00:40:13 2026\n"
       "  script.ps1                          A      165  Wed Oct  7 00:40:10 2026\n"
       "  Important Notes.txt                 A      100  Wed Oct  7 00:40:12 2026\n"
       "  boring.dat                          A       10  Wed Oct  7 00:40:12 2026\n")


def test_parse_shares_skips_header_and_divider():
    shares = smb_enum.parse_shares(_SHARES)
    assert ("ADMIN$", "Disk", "Remote Admin") in shares
    assert ("NETLOGON", "Disk", "Logon server share") in shares
    assert all(t != "----" for _, t, _ in shares)          # divider not captured


def test_parse_files_and_notable():
    files = smb_enum.parse_files(_LS)
    assert files == ["script.ps1", "Important Notes.txt", "boring.dat"]  # keeps spaces
    assert smb_enum.notable(files) == ["script.ps1", "Important Notes.txt"]  # not .dat


def test_enumerate_shares_lists_readable_disk_shares(monkeypatch):
    cred = Credential("smb", "robb.stark", "x", "north")

    def fake_smb(args, c, timeout=25):
        if args[0] == "-L":
            return _SHARES, "ok"
        # ls on a disk share
        return _LS, "ok"

    monkeypatch.setattr(smb_enum, "_smb", fake_smb)
    facts = smb_enum.enumerate_shares("10.0.0.1", cred)
    # ADMIN$/IPC$ are not listed for files; Data (non-admin disk) is readable
    assert "Data" in facts["readable"]
    assert "ADMIN$" not in facts["readable"]
    assert "Data/script.ps1" in facts["notable"]


def test_enumerate_shares_none_on_auth_fail(monkeypatch):
    monkeypatch.setattr(smb_enum, "_smb",
                        lambda *a, **k: ("NT_STATUS_LOGON_FAILURE", "auth_failed"))
    assert smb_enum.enumerate_shares("10.0.0.1", Credential("smb", "u", "p")) is None
