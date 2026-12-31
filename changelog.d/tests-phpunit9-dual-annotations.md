---
section: Tests
---
PHPUnit 9.6 docblock twins (`@group`, `@coversDefaultClass`, `@covers`, `@dataProvider`, `@runTestsInSeparateProcesses`) are gone wherever the matching PHPUnit 11 attributes already existed. Drupal 11.4 discovers tests from `#[Group]`. Product behavior is unchanged.
