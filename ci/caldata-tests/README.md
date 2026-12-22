# CALDATA integration tests

Tests for `ci/patches/0004-hotplug-ax53-caldata-validate.patch` (replacement)
and `ci/check-caldata-patch.py`.

## Local/CI commands

```sh
python3 ci/check-caldata-patch.py --selftest
python3 ci/check-caldata-patch.py ci/patches/0004-hotplug-ax53-caldata-validate.patch
python3 ci/caldata-tests/test_caldata_hotplug.py
sh ci/caldata-tests/run-busybox-smoke.sh \
  /path/to/busybox-1.38.0 \
  ci/patches/0004-hotplug-ax53-caldata-validate.patch \
  ci/caldata-tests/fixtures/11-ath11k-caldata.after-0003
```

`test_caldata_hotplug.py` uses host `sh`/`dash`, synthetic ART windows and
mock `dd`/`hexdump`; it does not test BusyBox. The BusyBox smoke script is
run by the `caldata-busybox-runtime` CI job with a BusyBox 1.38.0 built from
the pinned upstream tarball; it is **NOT RUN** when only host dash is
available.

Fixtures:

- `fixtures/11-ath11k-caldata.after-0003` — base state after patches 0001–0003
  (the replacement patch applies to this).
- `fixtures/11-ath11k-caldata.after-0004` — legacy defective patch 0004
  output, retained only to verify regression patterns in the checker/harness.
  It is not applied to production images.
