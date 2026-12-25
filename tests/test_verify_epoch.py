"""An RPM version's epoch, as the checked server claims it."""

import pytest

from checker.verify.rpm import PackageError, split_evr


def test_an_ordinary_epoch_is_read():
    assert split_evr("2:1.5.1-29.el9_4") == (2, "1.5.1", "29.el9_4")
    assert split_evr("4294967295:1-1") == (4294967295, "1", "1")
    assert split_evr("1.5.1-29.el9_4") == (None, "1.5.1", "29.el9_4")


@pytest.mark.parametrize("epoch", ["9" * 5000, "9" * 11, "", "-1", "1.0", chr(0xB2), chr(0x661)])
def test_an_odd_epoch_is_refused_not_a_crash(epoch):
    with pytest.raises(PackageError, match="an odd epoch"):
        split_evr(f"{epoch}:1.5.1-29.el9_4")
