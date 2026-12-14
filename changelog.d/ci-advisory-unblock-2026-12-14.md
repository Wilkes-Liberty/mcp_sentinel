---
section: Tests
---
CI installs `composer/installers` 2.4 in the audit scaffold, which fixes
PKSA-34nn-8jjm-w4x3. The Drupal 10.6 CI jobs ignore two `masterminds/html5`
advisories, CI only, because `drupal/core-recommended` 10.6 pins html5
~2.10.0 and no fixed release fits that pin. Site installs still report
both advisories.
