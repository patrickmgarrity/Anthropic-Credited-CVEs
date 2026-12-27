# ANTHROPIC CVE TRACKER

## Overview
Tracking vulnerabilities that credit the Anthropic research team and are possibly discovered by [Project Glasswing](https://www.anthropic.com/glasswing).

**CVEs: 734**

**GHSAs w/o CVE: 227**

**Advisories w/o GHSA/CVE: 120**

## Distributions

<table>
  <tr>
    <td>
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="assets/cvss-severity-dark.svg">
        <img alt="CVSS severity distribution" src="assets/cvss-severity.svg" width="440">
      </picture>
    </td>
    <td>
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="assets/kev-exploited-dark.svg">
        <img alt="Exploited in the wild (VulnCheck KEV)" src="assets/kev-exploited.svg" width="440">
      </picture>
    </td>
  </tr>
  <tr>
    <td colspan="2">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="assets/monthly-additions-dark.svg">
        <img alt="CVEs added per month" src="assets/monthly-additions.svg" width="880">
      </picture>
    </td>
  </tr>
</table>

## Anthropic Research

- [Tracking CVEs Attributed to Anthropic Researchers and Project Glasswing](https://www.vulncheck.com/blog/anthropic-glasswing-cves)
- [Observations on Anthropic’s Vulnerability Disclosure Ledger](https://www.vulncheck.com/blog/anthropic-ledger)
- [Has Anthropic Glasswing Lived Up to the Hype it brought this year?](https://www.vulncheck.com/blog/state-of-exploitation-1h-2026#has-anthropic-glasswing-lived-up-to-the-hype-it-brought-this-year)
- [The Anthropic Glasswing Receipts Are Starting to Trickle In](https://www.vulncheck.com/blog/anthropic-glasswing-receipts)
- [After 7-months, Glasswing Overwelms Maintainers with Underwhelming Findings](https://www.vulncheck.com/blog/anthropic-glasswing-november-update)

## Add a Vulnerability
If you find an Anthropic credited vulnerability, please open a Pull Request or Send me a message on linkedin or in the [Extended Vulnerability Community Discord](https://discord.gg/yTRXwepK).

## Considerations

This project is maintained on a best effort basis.

## The List

<!-- BEGIN_CVE_TABLE -->
| CVE | Date | Vendor | Product | CVSS | Ledger | vcKEV | Credit |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [CVE-2026-111437](https://www.cve.org/CVERecord?id=CVE-2026-111437) | 2026-12-26 | django-import-export | django-import-export | 6.5 |  |  | Anthropic finding ANT-2026-H81LRF3W, seen on GitHub: https://github.com/cookiecutter/cookiecutter-django/pull/7018 |
| [CVE-2026-158239](https://www.cve.org/CVERecord?id=CVE-2026-158239) | 2026-12-22 | HumHub | HumHub | 5.3 |  |  | OrolXamraev \| Anthropic's OSS Scanner \| Lucas Bartholemy |
| [CVE-2026-120664](https://www.cve.org/CVERecord?id=CVE-2026-120664) | 2026-12-22 | OpenSSL Projects | OpenSSL Library | 7.5 |  |  | Anthropic's OSS Scanner. \| Bob Beck |
| [CVE-2026-156416](https://www.cve.org/CVERecord?id=CVE-2026-156416) | 2026-12-20 | FFmpeg | FFmpeg | 7.3 |  |  | Joshua Rogers (AISLE Research), Anthropic's OSS Scanner \| Michael Niedermayer |
| [CVE-2026-156415](https://www.cve.org/CVERecord?id=CVE-2026-156415) | 2026-12-20 | FFmpeg | FFmpeg | 6.8 |  |  | Joshua Rogers (AISLE Research), Anthropic's OSS Scanner \| Michael Niedermayer |
| [CVE-2026-156414](https://www.cve.org/CVERecord?id=CVE-2026-156414) | 2026-12-20 | FFmpeg | FFmpeg | 8.5 |  |  | Joshua Rogers (AISLE Research), Anthropic's OSS Scanner \| Michael Niedermayer |
| [CVE-2026-156413](https://www.cve.org/CVERecord?id=CVE-2026-156413) | 2026-12-20 | FFmpeg | FFmpeg | 6.9 |  |  | Joshua Rogers (AISLE Research), Anthropic's OSS Scanner \| Michael Niedermayer |
| [CVE-2026-156412](https://www.cve.org/CVERecord?id=CVE-2026-156412) | 2026-12-20 | FFmpeg | FFmpeg | 6.9 |  |  | Joshua Rogers (AISLE Research), Anthropic's OSS Scanner \| Michael Niedermayer |
| [CVE-2026-156411](https://www.cve.org/CVERecord?id=CVE-2026-156411) | 2026-12-20 | FFmpeg | FFmpeg | 5.8 |  |  | Joshua Rogers (AISLE Research), Anthropic's OSS Scanner \| Michael Niedermayer |
| [CVE-2026-156407](https://www.cve.org/CVERecord?id=CVE-2026-156407) | 2026-12-20 | FFmpeg | FFmpeg | 6.9 |  |  | Joshua Rogers (AISLE Research), Anthropic's OSS Scanner \| Michael Niedermayer |
| [CVE-2026-154344](https://www.cve.org/CVERecord?id=CVE-2026-154344) | 2026-12-19 | wolfSSL | wolfSSL | 2.3 |  |  | Anthropic OSS Scanner (finding ANT-2026-99DUO6FL) |
| [CVE-2026-154341](https://www.cve.org/CVERecord?id=CVE-2026-154341) | 2026-12-19 | wolfSSL | wolfSSL | 6.3 |  |  | Anthropic OSS Scanner (finding ANT-2026-MPN4R7ZT) |
| [CVE-2026-154324](https://www.cve.org/CVERecord?id=CVE-2026-154324) | 2026-12-19 | wolfSSL | wolfSSL | 6.0 |  |  | Anthropic OSS Scanner (finding ANT-2026-ST27MLWN) |
| [CVE-2026-151872](https://www.cve.org/CVERecord?id=CVE-2026-151872) | 2026-12-19 | wolfSSL | wolfSSL | 2.3 |  |  | Anthropic OSS scanner |
| [CVE-2026-150192](https://www.cve.org/CVERecord?id=CVE-2026-150192) | 2026-12-19 | wolfSSL | wolfSSL | 8.3 |  |  | Anthropic oss-scanner |
| [CVE-2026-150191](https://www.cve.org/CVERecord?id=CVE-2026-150191) | 2026-12-19 | wolfSSL | wolfSSL | 8.3 |  |  | Anthropic oss-scanner |
| [CVE-2026-124335](https://www.cve.org/CVERecord?id=CVE-2026-124335) | 2026-12-19 | curl | curl | 7.5 |  |  | Anthropic's OSS Scanner \| Viktor Szakats \| Jay Satiro |
| [CVE-2026-124334](https://www.cve.org/CVERecord?id=CVE-2026-124334) | 2026-12-19 | curl | curl | 7.5 |  |  | Anthropic's OSS Scanner \| Stefan Eissing |
| [CVE-2026-124332](https://www.cve.org/CVERecord?id=CVE-2026-124332) | 2026-12-19 | curl | curl | 7.5 |  |  | Anthropic OSS Scanner \| Jay Satiro |
| [CVE-2026-121726](https://www.cve.org/CVERecord?id=CVE-2026-121726) | 2026-12-19 | wolfSSL Inc. | wolfSSL | 3.7 |  |  | Anthropic OSS program \| Jeroen Robben |
| [CVE-2026-155686](https://www.cve.org/CVERecord?id=CVE-2026-155686) | 2026-12-18 | MISP | misp-modules | 5.3 |  |  | Alexandre Dulaunoy \| GitHub Security Lab Taskflow Agent \| "Bas Alberts" anticomputer @github |
| [CVE-2026-155046](https://www.cve.org/CVERecord?id=CVE-2026-155046) | 2026-12-18 |  |  | 9.1 |  |  | Anthropic's OSS Scanner |
| [CVE-2026-155045](https://www.cve.org/CVERecord?id=CVE-2026-155045) | 2026-12-18 |  |  | 5.4 |  |  | Anthropic's OSS Scanner |
| [CVE-2026-155044](https://www.cve.org/CVERecord?id=CVE-2026-155044) | 2026-12-18 |  |  | 6.5 |  |  | Anthropic's OSS Scanner |
| [CVE-2026-155043](https://www.cve.org/CVERecord?id=CVE-2026-155043) | 2026-12-18 |  |  | 7.8 |  |  | Anthropic's OSS Scanner |
| [CVE-2026-155042](https://www.cve.org/CVERecord?id=CVE-2026-155042) | 2026-12-18 |  |  | 9.8 |  |  | Anthropic's OSS Scanner |
| [CVE-2026-155041](https://www.cve.org/CVERecord?id=CVE-2026-155041) | 2026-12-18 |  |  | 9.8 |  |  | Anthropic's OSS Scanner |
| [CVE-2026-155040](https://www.cve.org/CVERecord?id=CVE-2026-155040) | 2026-12-18 |  |  | 9.8 |  |  | Anthropic's OSS Scanner |
| [CVE-2026-155039](https://www.cve.org/CVERecord?id=CVE-2026-155039) | 2026-12-18 |  |  | 6.1 |  |  | Anthropic's OSS Scanner |
| [CVE-2026-155037](https://www.cve.org/CVERecord?id=CVE-2026-155037) | 2026-12-18 |  |  | 9.1 |  |  | Anthropic's OSS Scanner |
| [CVE-2026-155036](https://www.cve.org/CVERecord?id=CVE-2026-155036) | 2026-12-18 |  |  | 9.8 |  |  | Anthropic's OSS Scanner |
| [CVE-2026-155035](https://www.cve.org/CVERecord?id=CVE-2026-155035) | 2026-12-18 |  |  | 9.8 |  |  | Anthropic's OSS Scanner |
| [CVE-2026-155034](https://www.cve.org/CVERecord?id=CVE-2026-155034) | 2026-12-18 |  |  | 9.1 |  |  | Anthropic's OSS Scanner |
| [CVE-2026-154210](https://www.cve.org/CVERecord?id=CVE-2026-154210) | 2026-12-18 | Sibionics | SIBIONICS GS3 | 8.7 |  |  | Mohamed Ouad (Doyensec) |
| [CVE-2026-101932](https://www.cve.org/CVERecord?id=CVE-2026-101932) | 2026-12-18 | The Document Foundation | LibreOffice | 5.4 |  |  | Claude, found by Anthropic using agents to study the security of open-source projects \| Ada Logics, validating and reporting \| Caolán McNamara of Collabora Productivity |
| [CVE-2026-101931](https://www.cve.org/CVERecord?id=CVE-2026-101931) | 2026-12-18 | The Document Foundation | LibreOffice | 7.3 |  |  | Claude, found by Anthropic using agents to study the security of open-source projects \| Ada Logics, validating and reporting \| Werner S. Teunissen (wSite Technology) \| Michael Stahl of Collabora Productivity \| Stephan Bergmann of Collabora Productivity |
| [CVE-2026-154269](https://www.cve.org/CVERecord?id=CVE-2026-154269) | 2026-12-17 | Drupal | Drupal core | 5.3 |  | ✅ | Discovered by Anthropic's OSS Scanner, as vulnerabilities ANT-2026-A0G3R7C7, ANT-2026-5W3IZJDE, and ANT-2026-6Q59KHDW. SA-CORE-2026-020 (https://www.drupal.org/sa-core-2026-020), JSON:API module information disclosure (insufficient access checks on restricted data). Drupal risk: Critical 17/25. Exploited in the wild per advisory. Affected: <10.6.24, >=11.0.0 <11.4.15, >=11.5.0 <11.5.1, >=12.0.0 <12.0.1. |
| [CVE-2026-152654](https://www.cve.org/CVERecord?id=CVE-2026-152654) | 2026-12-17 | SonicWall | SMA1000 | 9.8 |  | ✅ | Vlad Stolyarov, Defense Threats at Anthropic |
| [CVE-2026-143945](https://www.cve.org/CVERecord?id=CVE-2026-143945) | 2026-12-17 | nodejs | node | 9.8 |  | ✅ | Tyler Nighswander in collaboration with Claude and Anthropic Research \| RafaelGSS \| anonrig \| legendecas \| marco-ippolito \| mcollina \| richardlau \| ruyadorno \| UlisesGascon \| aduh95 |
| [CVE-2026-128988](https://www.cve.org/CVERecord?id=CVE-2026-128988) | 2026-12-17 | PHP Group | PHP | 9.2 |  |  | Kangjun Heo \| Manuel Fernandez \| haoxiang Yan \| Adam Korcz (Ada Logics / Anthropic) \| Artem Ukrainskiy \| Nithissh \| Leizhen Zhang \| DshtAnger \| Kushal Khemka \| Akira \| Jakub Zelenka \| Jakub Zelenka \| Arnaud Le Blanc \| Ilia Alshanetsky |
| [CVE-2026-154165](https://www.cve.org/CVERecord?id=CVE-2026-154165) | 2026-12-16 | libexpat | libexpat | 8.8 |  |  | Bartłomiej Dmitruk of Striga.ai \| Thai Duong of Calif.io in collaboration with Anthropic \| Ion Tereshenko \| Myagmartseren (team Kheshig) \| Sebastian Pipping |
| [CVE-2026-153407](https://www.cve.org/CVERecord?id=CVE-2026-153407) | 2026-12-16 | Symfony | symfony/ux-live-component | 6.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-152734](https://www.cve.org/CVERecord?id=CVE-2026-152734) | 2026-12-16 | Symfony | symfony/ux-live-component | 2.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-152733](https://www.cve.org/CVERecord?id=CVE-2026-152733) | 2026-12-16 | Symfony | symfony/ux-live-component | 2.3 |  |  | Anthropic OSS Scanner \| Hugo Alliaume |
| [CVE-2026-152732](https://www.cve.org/CVERecord?id=CVE-2026-152732) | 2026-12-16 | Symfony | symfony/ux-icons | 5.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-152731](https://www.cve.org/CVERecord?id=CVE-2026-152731) | 2026-12-16 | Symfony | symfony/ux-icons | 5.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-152730](https://www.cve.org/CVERecord?id=CVE-2026-152730) | 2026-12-16 | Symfony | symfony/ux-icons | 2.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-152729](https://www.cve.org/CVERecord?id=CVE-2026-152729) | 2026-12-16 | Symfony | symfony/ux-icons | 5.1 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-152727](https://www.cve.org/CVERecord?id=CVE-2026-152727) | 2026-12-16 | Symfony | symfony/ux-live-component | 6.0 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-152726](https://www.cve.org/CVERecord?id=CVE-2026-152726) | 2026-12-16 | Symfony | symfony/ux-cloudinary-image | 2.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-152725](https://www.cve.org/CVERecord?id=CVE-2026-152725) | 2026-12-16 | Symfony | symfony/ux-upload | 2.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-152724](https://www.cve.org/CVERecord?id=CVE-2026-152724) | 2026-12-16 | Symfony | symfony/ux-upload | 2.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-152723](https://www.cve.org/CVERecord?id=CVE-2026-152723) | 2026-12-16 | Symfony | symfony/ux-upload | 7.2 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-152722](https://www.cve.org/CVERecord?id=CVE-2026-152722) | 2026-12-16 | Symfony | symfony/ux-live-component | 2.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-152721](https://www.cve.org/CVERecord?id=CVE-2026-152721) | 2026-12-16 | Symfony | symfony/ux-router | 5.3 |  |  | Anthropic OSS Scanner \| Hugo Alliaume |
| [CVE-2026-152720](https://www.cve.org/CVERecord?id=CVE-2026-152720) | 2026-12-16 | Symfony | symfony/ux-router | 5.3 |  |  | Anthropic OSS Scanner \| Hugo Alliaume |
| [CVE-2026-152719](https://www.cve.org/CVERecord?id=CVE-2026-152719) | 2026-12-16 | Symfony | symfony/ux-autocomplete | 2.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-152718](https://www.cve.org/CVERecord?id=CVE-2026-152718) | 2026-12-16 | Symfony | symfony/ux-toolkit | 1.8 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-152716](https://www.cve.org/CVERecord?id=CVE-2026-152716) | 2026-12-16 | Symfony | symfony/ux-turbo | 2.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-152714](https://www.cve.org/CVERecord?id=CVE-2026-152714) | 2026-12-16 | Symfony | symfony/ux-cropperjs | 6.9 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-152713](https://www.cve.org/CVERecord?id=CVE-2026-152713) | 2026-12-16 | Symfony | symfony/ux-calendar-link | 6.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-152711](https://www.cve.org/CVERecord?id=CVE-2026-152711) | 2026-12-16 | Symfony | symfony/ux-calendar-link | 2.1 |  |  | Anthropic OSS Scanner \| Hugo Alliaume |
| [CVE-2026-152710](https://www.cve.org/CVERecord?id=CVE-2026-152710) | 2026-12-16 | Symfony | symfony/ux-upload | 2.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-152709](https://www.cve.org/CVERecord?id=CVE-2026-152709) | 2026-12-16 | Symfony | symfony/ux-live-component | 6.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-152708](https://www.cve.org/CVERecord?id=CVE-2026-152708) | 2026-12-16 | Symfony | symfony/ux-live-component | 2.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-152707](https://www.cve.org/CVERecord?id=CVE-2026-152707) | 2026-12-16 | Symfony | symfony/ux-autocomplete | 6.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-151746](https://www.cve.org/CVERecord?id=CVE-2026-151746) | 2026-12-16 | Symfony | symfony/json-path | 6.3 |  |  | Anthropic OSS Scanner \| Alexandre Daubois |
| [CVE-2026-151745](https://www.cve.org/CVERecord?id=CVE-2026-151745) | 2026-12-16 | Symfony | symfony/http-client | 2.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-151744](https://www.cve.org/CVERecord?id=CVE-2026-151744) | 2026-12-16 | Symfony | symfony/validator | 8.2 |  |  | Anthropic OSS Scanner \| Oliver Schwietering \| Christian Flothmann |
| [CVE-2026-151743](https://www.cve.org/CVERecord?id=CVE-2026-151743) | 2026-12-16 | Symfony | symfony/http-kernel | 2.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-151742](https://www.cve.org/CVERecord?id=CVE-2026-151742) | 2026-12-16 | Symfony | symfony/security-core | 6.3 |  |  | Anthropic OSS Scanner \| Mathieu Santostefano |
| [CVE-2026-151739](https://www.cve.org/CVERecord?id=CVE-2026-151739) | 2026-12-16 | Symfony | symfony/security-http | 2.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-151736](https://www.cve.org/CVERecord?id=CVE-2026-151736) | 2026-12-16 | Symfony | symfony/html-sanitizer | 8.7 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-151735](https://www.cve.org/CVERecord?id=CVE-2026-151735) | 2026-12-16 | Symfony | symfony/smsense-notifier | 2.3 |  |  | Anthropic OSS Scanner \| Yonatan Levi (Orca Security) \| Hugo Alliaume |
| [CVE-2026-151734](https://www.cve.org/CVERecord?id=CVE-2026-151734) | 2026-12-16 | Symfony | symfony/form | 6.3 |  |  | Anthropic OSS Scanner \| Mathias Arlaud |
| [CVE-2026-151733](https://www.cve.org/CVERecord?id=CVE-2026-151733) | 2026-12-16 | Symfony | symfony/mailer | 2.3 |  |  | Anthropic OSS Scanner \| Hugo Alliaume |
| [CVE-2026-151732](https://www.cve.org/CVERecord?id=CVE-2026-151732) | 2026-12-16 | Symfony | symfony/html-sanitizer | 2.1 |  |  | Anthropic OSS Scanner \| Hugo Alliaume |
| [CVE-2026-151731](https://www.cve.org/CVERecord?id=CVE-2026-151731) | 2026-12-16 | Symfony | symfony/html-sanitizer | 2.3 |  |  | Anthropic OSS Scanner \| Hugo Alliaume |
| [CVE-2026-151730](https://www.cve.org/CVERecord?id=CVE-2026-151730) | 2026-12-16 | Symfony | symfony/json-path | 6.3 |  |  | Anthropic OSS Scanner \| Alexandre Daubois |
| [CVE-2026-151729](https://www.cve.org/CVERecord?id=CVE-2026-151729) | 2026-12-16 | Symfony | symfony/json-path | 6.3 |  |  | Anthropic OSS Scanner \| Alexandre Daubois |
| [CVE-2026-151725](https://www.cve.org/CVERecord?id=CVE-2026-151725) | 2026-12-16 | Symfony | symfony/serializer | 8.2 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-151724](https://www.cve.org/CVERecord?id=CVE-2026-151724) | 2026-12-16 | Symfony | symfony/dom-crawler | 2.3 |  |  | Anthropic OSS Scanner \| Mathias Arlaud |
| [CVE-2026-151723](https://www.cve.org/CVERecord?id=CVE-2026-151723) | 2026-12-16 | Symfony | symfony/browser-kit | 8.2 |  |  | Anthropic OSS Scanner \| Alexandre Daubois |
| [CVE-2026-150097](https://www.cve.org/CVERecord?id=CVE-2026-150097) | 2026-12-16 | Symfony | symfony/http-kernel | 6.3 |  |  | Anthropic OSS Scanner \| Johannes Wachter |
| [CVE-2026-149652](https://www.cve.org/CVERecord?id=CVE-2026-149652) | 2026-12-16 | Symfony | symfony/http-client | 6.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-149651](https://www.cve.org/CVERecord?id=CVE-2026-149651) | 2026-12-16 | Symfony | symfony/http-client | 6.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-149650](https://www.cve.org/CVERecord?id=CVE-2026-149650) | 2026-12-16 | Symfony | symfony/security-bundle | 5.9 |  |  | Anthropic OSS Scanner \| Johannes Wachter |
| [CVE-2026-149648](https://www.cve.org/CVERecord?id=CVE-2026-149648) | 2026-12-16 | Symfony | symfony/psr-http-message-bridge | 6.3 |  |  | Anthropic OSS Scanner \| Mathias Arlaud |
| [CVE-2026-149647](https://www.cve.org/CVERecord?id=CVE-2026-149647) | 2026-12-16 | Symfony | symfony/psr-http-message-bridge | 9.2 |  |  | Anthropic OSS Scanner \| Mathias Arlaud |
| [CVE-2026-149646](https://www.cve.org/CVERecord?id=CVE-2026-149646) | 2026-12-16 | Symfony | symfony/http-kernel | 5.9 |  |  | Anthropic OSS Scanner \| Johannes Wachter |
| [CVE-2026-149645](https://www.cve.org/CVERecord?id=CVE-2026-149645) | 2026-12-16 | Symfony | symfony/html-sanitizer | 2.3 |  |  | Anthropic OSS Scanner \| Hugo Alliaume |
| [CVE-2026-149636](https://www.cve.org/CVERecord?id=CVE-2026-149636) | 2026-12-16 | Symfony | symfony/serializer | 6.3 |  |  | Anthropic OSS Scanner \| Johannes Wachter \| Mathias Arlaud \| Nicolas Grekas |
| [CVE-2026-149634](https://www.cve.org/CVERecord?id=CVE-2026-149634) | 2026-12-16 | Symfony | symfony/http-client | 6.3 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-149633](https://www.cve.org/CVERecord?id=CVE-2026-149633) | 2026-12-16 | Symfony | symfony/expression-language | 8.2 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-149632](https://www.cve.org/CVERecord?id=CVE-2026-149632) | 2026-12-16 | Symfony | symfony/security-http | 7.6 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-149630](https://www.cve.org/CVERecord?id=CVE-2026-149630) | 2026-12-16 | Symfony | symfony/error-handler | 6.3 |  |  | Anthropic OSS Scanner \| Johannes Wachter |
| [CVE-2026-149629](https://www.cve.org/CVERecord?id=CVE-2026-149629) | 2026-12-16 | Symfony | symfony/security-http | 5.9 |  |  | Anthropic OSS Scanner \| Johannes Wachter |
| [CVE-2026-149628](https://www.cve.org/CVERecord?id=CVE-2026-149628) | 2026-12-16 | Symfony | symfony/http-kernel | 8.3 |  |  | Anthropic OSS Scanner \| Johannes Wachter \| Danh Phan |
| [CVE-2026-149627](https://www.cve.org/CVERecord?id=CVE-2026-149627) | 2026-12-16 | Symfony | symfony/security-core | 2.1 |  |  | Anthropic OSS Scanner \| Nicolas Grekas |
| [CVE-2026-149626](https://www.cve.org/CVERecord?id=CVE-2026-149626) | 2026-12-16 | Symfony | symfony/http-client | 2.3 |  |  | Anthropic OSS Scanner \| Simon André |
| [CVE-2026-149625](https://www.cve.org/CVERecord?id=CVE-2026-149625) | 2026-12-16 | Symfony | symfony/http-client | 6.3 |  |  | Anthropic OSS Scanner \| Simon André \| graystack |
| [CVE-2026-149624](https://www.cve.org/CVERecord?id=CVE-2026-149624) | 2026-12-16 | Symfony | symfony/http-client | 6.3 |  |  | Anthropic OSS Scanner \| Simon André |
| [CVE-2026-149623](https://www.cve.org/CVERecord?id=CVE-2026-149623) | 2026-12-16 | Symfony | symfony/http-kernel | 6.3 |  |  | Anthropic OSS Scanner \| Johannes Wachter |
| [CVE-2026-149622](https://www.cve.org/CVERecord?id=CVE-2026-149622) | 2026-12-16 | Symfony | symfony/http-foundation | 6.3 |  |  | Anthropic OSS Scanner \| Mathias Arlaud |
| [CVE-2026-149621](https://www.cve.org/CVERecord?id=CVE-2026-149621) | 2026-12-16 | Symfony | symfony/framework-bundle | 2.3 |  |  | Anthropic OSS Scanner \| Tugdual Saunier |
| [CVE-2026-149620](https://www.cve.org/CVERecord?id=CVE-2026-149620) | 2026-12-16 | Symfony | symfony/routing | 6.3 |  |  | Anthropic OSS Scanner \| Tugdual Saunier |
| [CVE-2026-149619](https://www.cve.org/CVERecord?id=CVE-2026-149619) | 2026-12-16 | Symfony | symfony/routing | 6.3 |  |  | Anthropic OSS Scanner \| Tugdual Saunier |
| [CVE-2026-149618](https://www.cve.org/CVERecord?id=CVE-2026-149618) | 2026-12-16 | Symfony | symfony/http-kernel | 6.3 |  |  | Anthropic OSS Scanner \| Johannes Wachter |
| [CVE-2026-149617](https://www.cve.org/CVERecord?id=CVE-2026-149617) | 2026-12-16 | Symfony | symfony/http-kernel | 8.2 |  |  | Anthropic OSS Scanner \| Johannes Wachter \| Nicolas Grekas |
| [CVE-2026-149616](https://www.cve.org/CVERecord?id=CVE-2026-149616) | 2026-12-16 | Symfony | symfony/form | 2.1 |  |  | Anthropic OSS Scanner \| Mathias Arlaud |
| [CVE-2026-149615](https://www.cve.org/CVERecord?id=CVE-2026-149615) | 2026-12-16 | Symfony | symfony/serializer | 6.3 |  |  | Anthropic OSS Scanner \| Mathias Arlaud |
| [CVE-2026-149614](https://www.cve.org/CVERecord?id=CVE-2026-149614) | 2026-12-16 | Symfony | symfony/serializer | 8.2 |  |  | Anthropic OSS Scanner \| Mathias Arlaud |
| [CVE-2026-149613](https://www.cve.org/CVERecord?id=CVE-2026-149613) | 2026-12-16 | Symfony | symfony/serializer | 8.4 |  |  | Anthropic OSS Scanner \| Mathias Arlaud |
| [CVE-2026-149612](https://www.cve.org/CVERecord?id=CVE-2026-149612) | 2026-12-16 | Symfony | symfony/security-bundle | 6.3 |  |  | Anthropic OSS Scanner \| Mathieu Santostefano |
| [CVE-2026-149611](https://www.cve.org/CVERecord?id=CVE-2026-149611) | 2026-12-16 | Symfony | symfony/serializer | 8.2 |  |  | Anthropic OSS Scanner \| Simon André |
| [CVE-2026-149610](https://www.cve.org/CVERecord?id=CVE-2026-149610) | 2026-12-16 | Symfony | symfony/mailer | 6.3 |  |  | Anthropic OSS Scanner \| Hugo Alliaume |
| [CVE-2026-149609](https://www.cve.org/CVERecord?id=CVE-2026-149609) | 2026-12-16 | Symfony | symfony/serializer | 8.7 |  |  | Anthropic OSS Scanner \| Simon André |
| [CVE-2026-149608](https://www.cve.org/CVERecord?id=CVE-2026-149608) | 2026-12-16 | Symfony | symfony/mime | 2.3 |  |  | Anthropic OSS Scanner \| Hugo Alliaume |
| [CVE-2026-149607](https://www.cve.org/CVERecord?id=CVE-2026-149607) | 2026-12-16 | Symfony | symfony/mime | 6.3 |  |  | Anthropic OSS Scanner \| Hugo Alliaume |
| [CVE-2026-149606](https://www.cve.org/CVERecord?id=CVE-2026-149606) | 2026-12-16 | Symfony | symfony/mime | 8.2 |  |  | Anthropic OSS Scanner \| Hugo Alliaume |
| [CVE-2026-149605](https://www.cve.org/CVERecord?id=CVE-2026-149605) | 2026-12-16 | Symfony | symfony/mime | 8.2 |  |  | Anthropic OSS Scanner \| Hugo Alliaume |
| [CVE-2026-149604](https://www.cve.org/CVERecord?id=CVE-2026-149604) | 2026-12-16 | Symfony | symfony/mime | 8.2 |  |  | Anthropic OSS Scanner \| Hugo Alliaume |
| [CVE-2026-149603](https://www.cve.org/CVERecord?id=CVE-2026-149603) | 2026-12-16 | Symfony | symfony/http-foundation | 8.2 |  |  | Anthropic OSS Scanner \| Hristijan Manasijev \| Nicolas Grekas |
| [CVE-2026-146979](https://www.cve.org/CVERecord?id=CVE-2026-146979) | 2026-12-16 | Symfony | symfony/html-sanitizer | 2.3 |  |  | Anthropic OSS Scanner \| Hugo Alliaume \| Nicolas Grekas |
| [CVE-2026-145687](https://www.cve.org/CVERecord?id=CVE-2026-145687) | 2026-12-16 | n/a | PgBouncer | 5.9 |  |  | Thanks to the Anthropic OSS program for finding and reporting this problem. |
| [CVE-2026-145686](https://www.cve.org/CVERecord?id=CVE-2026-145686) | 2026-12-16 | n/a | PgBouncer | 7.5 |  |  | Thanks to the Anthropic OSS program for finding and reporting this problem. |
| [CVE-2026-145684](https://www.cve.org/CVERecord?id=CVE-2026-145684) | 2026-12-16 | n/a | PgBouncer | 8.4 |  |  | Thanks to the Anthropic OSS program for finding and reporting this problem. |
| [CVE-2026-145683](https://www.cve.org/CVERecord?id=CVE-2026-145683) | 2026-12-16 | n/a | PgBouncer | 9.9 |  |  | Thanks to the Anthropic OSS program for finding and reporting this problem. |
| [CVE-2026-145682](https://www.cve.org/CVERecord?id=CVE-2026-145682) | 2026-12-16 | n/a | PgBouncer | 8.8 |  |  | Thanks to the Anthropic OSS program for finding and reporting this problem. |
| [CVE-2026-145681](https://www.cve.org/CVERecord?id=CVE-2026-145681) | 2026-12-16 | n/a | PgBouncer | 8.5 |  |  | Thanks to the Anthropic OSS program for finding and reporting this problem. |
| [CVE-2026-145680](https://www.cve.org/CVERecord?id=CVE-2026-145680) | 2026-12-16 | n/a | PgBouncer | 9.8 |  |  | Thanks to the Anthropic OSS program for finding and reporting this problem. |
| [CVE-2026-145679](https://www.cve.org/CVERecord?id=CVE-2026-145679) | 2026-12-16 | n/a | PgBouncer | 9.8 |  |  | Thanks to the Anthropic OSS program for finding and reporting this problem. |
| [CVE-2026-142569](https://www.cve.org/CVERecord?id=CVE-2026-142569) | 2026-12-16 | Xen | Xen | 7.5 |  |  | This issue was discovered by an automated scan run by AMD.  It was subsequently reported by Anthropic's OSS-Scanner service. |
| [CVE-2026-142568](https://www.cve.org/CVERecord?id=CVE-2026-142568) | 2026-12-16 | Xen | Xen | 7.5 |  |  | This issue was discovered by an automated scan run by AMD.  It was subsequently reported by Anthropic's OSS-Scanner service. |
| [CVE-2026-142567](https://www.cve.org/CVERecord?id=CVE-2026-142567) | 2026-12-16 | Xen | Xen | 7.5 |  |  | This issue was discovered by an automated scan run by AMD.  It was subsequently reported by Anthropic's OSS-Scanner service. |
| [CVE-2026-142566](https://www.cve.org/CVERecord?id=CVE-2026-142566) | 2026-12-16 | Xen | Xen | 7.5 |  |  | This issue was discovered by an automated scan run by AMD.  It was subsequently reported by Anthropic's OSS-Scanner service. |
| [CVE-2026-142565](https://www.cve.org/CVERecord?id=CVE-2026-142565) | 2026-12-16 | Xen | Xen | 9.1 |  |  | This issue was discovered by an automated scan run by AMD.  It was subsequently reported by Anthropic's OSS-Scanner service. |
| [CVE-2026-136450](https://www.cve.org/CVERecord?id=CVE-2026-136450) | 2026-12-15 | Apache Software Foundation | Apache Tomcat | 7.5 |  |  | Calif.io in collaboration with Anthropic |
| [GHSA-4cvg-pv76-wg37](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-4cvg-pv76-wg37) | 2026-12-14 | pip | pipdeptree | 2.5 |  |  | Anthropic finding ANT-2026-3XPM5260, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/988 |
| [GHSA-4gc3-pw2h-mp6v](https://github.com/tox-dev/tox/security/advisories/GHSA-4gc3-pw2h-mp6v) | 2026-12-14 | pip | tox | 2.6 |  |  | Anthropic finding ANT-2026-VW7QEX5J, seen on GitHub: https://github.com/tox-dev/tox/pull/4744 |
| [GHSA-4qx9-mgjw-vxq3](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-4qx9-mgjw-vxq3) | 2026-12-14 | pip | pipdeptree | 2.5 |  |  | Anthropic finding ANT-2026-F9GKI88N, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/993 |
| [GHSA-554j-xj8m-765r](https://github.com/tox-dev/tox/security/advisories/GHSA-554j-xj8m-765r) | 2026-12-14 | pip | tox | 2.2 |  |  | Anthropic finding ANT-2026-M26EUXLW, seen on GitHub: https://github.com/tox-dev/tox/pull/4731 |
| [GHSA-5qcg-6pgp-m848](https://github.com/tox-dev/tox/security/advisories/GHSA-5qcg-6pgp-m848) | 2026-12-14 | pip | tox | 2.6 |  |  | Anthropic finding ANT-2026-FJ5J0PS2, seen on GitHub: https://github.com/tox-dev/tox/pull/4743 |
| [GHSA-777j-f5p7-gmcr](https://github.com/tox-dev/tox/security/advisories/GHSA-777j-f5p7-gmcr) | 2026-12-14 | pip | tox | 3.6 |  |  | Anthropic finding ANT-2026-4Z37I30B, seen on GitHub: https://github.com/tox-dev/tox/pull/4745 |
| [GHSA-7f98-mw5g-8v2x](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-7f98-mw5g-8v2x) | 2026-12-14 | pip | pipdeptree | 2.5 |  |  | Anthropic finding ANT-2026-FHQ4UO6Y, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/995 |
| [GHSA-93j9-x5f2-wvwv](https://github.com/tox-dev/tox/security/advisories/GHSA-93j9-x5f2-wvwv) | 2026-12-14 | pip | tox | 2.6 |  |  | Anthropic finding ANT-2026-TLE4ZTPA, seen on GitHub: https://github.com/tox-dev/tox/pull/4733 |
| [GHSA-9w6f-fhxf-6fmj](https://github.com/tox-dev/tox/security/advisories/GHSA-9w6f-fhxf-6fmj) | 2026-12-14 | pip | tox | 2.6 |  |  | Anthropic finding ANT-2026-OL2PZ6FL, seen on GitHub: https://github.com/tox-dev/tox/pull/4740 |
| [GHSA-cq97-vc9p-w6v6](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-cq97-vc9p-w6v6) | 2026-12-14 | pip | pipdeptree | 2.5 |  |  | Anthropic finding ANT-2026-P2ZP26PX, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/999 |
| [GHSA-fjxm-3v4q-mrc4](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-fjxm-3v4q-mrc4) | 2026-12-14 | pip | pipdeptree | 3.3 |  |  | Anthropic finding ANT-2026-71WPHILP, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/992 |
| [GHSA-g63x-w47w-cjvc](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-g63x-w47w-cjvc) | 2026-12-14 | pip | pipdeptree | 2.5 |  |  | Anthropic finding ANT-2026-MOBAXTTW, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/997 |
| [GHSA-hq95-5vj2-3696](https://github.com/tox-dev/tox/security/advisories/GHSA-hq95-5vj2-3696) | 2026-12-14 | pip | tox | 2.2 |  |  | Anthropic finding ANT-2026-WTHA1AVB, seen on GitHub: https://github.com/tox-dev/tox/pull/4737 |
| [GHSA-hrr5-j85x-fjfm](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-hrr5-j85x-fjfm) | 2026-12-14 | pip | pipdeptree | 3.1 |  |  | Anthropic finding ANT-2026-UTWRZSFO, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/998 |
| [GHSA-j2m9-v782-2rm8](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-j2m9-v782-2rm8) | 2026-12-14 | pip | pipdeptree | 2.5 |  |  | Anthropic finding ANT-2026-88YFEV6K, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/994 |
| [GHSA-j8c3-2xqv-cwqp](https://github.com/tox-dev/tox/security/advisories/GHSA-j8c3-2xqv-cwqp) | 2026-12-14 | pip | tox | 6.0 |  |  | Anthropic finding ANT-2026-G057WQ8D, seen on GitHub: https://github.com/tox-dev/tox/pull/4729 |
| [GHSA-j8fp-82qv-37vx](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-j8fp-82qv-37vx) | 2026-12-14 | pip | pipdeptree | 3.3 |  |  | Anthropic finding ANT-2026-7GPTK3OK, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/990 |
| [GHSA-mvfm-5gjj-r5c8](https://github.com/tox-dev/tox/security/advisories/GHSA-mvfm-5gjj-r5c8) | 2026-12-14 | pip | tox | 2.2 |  |  | Anthropic finding ANT-2026-PLFKG4LT, seen on GitHub: https://github.com/tox-dev/tox/pull/4734 |
| [GHSA-p2p6-c6fj-75q5](https://github.com/tox-dev/tox/security/advisories/GHSA-p2p6-c6fj-75q5) | 2026-12-14 | pip | tox | 2.5 |  |  | Anthropic finding ANT-2026-H567PLUS, seen on GitHub: https://github.com/tox-dev/tox/pull/4742 |
| [GHSA-q968-v99w-727x](https://github.com/tox-dev/tox/security/advisories/GHSA-q968-v99w-727x) | 2026-12-14 | pip | tox | 6.3 |  |  | Anthropic finding ANT-2026-H3VKOPV0, seen on GitHub: https://github.com/tox-dev/tox/pull/4736 |
| [GHSA-qfqh-7fv5-76pp](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-qfqh-7fv5-76pp) | 2026-12-14 | pip | pipdeptree | 2.5 |  |  | Anthropic finding ANT-2026-KVKLN4FI, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/996 |
| [GHSA-r26m-gvq5-52fc](https://github.com/tox-dev/tox/security/advisories/GHSA-r26m-gvq5-52fc) | 2026-12-14 | pip | tox | 2.6 |  |  | Anthropic finding ANT-2026-QQPLMG5T, seen on GitHub: https://github.com/tox-dev/tox/pull/4739 |
| [GHSA-vf8r-x2gm-5639](https://github.com/tox-dev/tox/security/advisories/GHSA-vf8r-x2gm-5639) | 2026-12-14 | pip | tox | 2.2 |  |  | Anthropic finding ANT-2026-HBI3IMHZ, seen on GitHub: https://github.com/tox-dev/tox/pull/4732 |
| [GHSA-vp38-hmc2-rv5x](https://github.com/tox-dev/tox/security/advisories/GHSA-vp38-hmc2-rv5x) | 2026-12-14 | pip | tox | 2.6 |  |  | Anthropic finding ANT-2026-8WEMP8V5, seen on GitHub: https://github.com/tox-dev/tox/pull/4730 |
| [GHSA-xr87-55p9-83gf](https://github.com/tox-dev/tox/security/advisories/GHSA-xr87-55p9-83gf) | 2026-12-14 | pip | tox | 2.2 |  |  | Anthropic finding ANT-2026-RK021ATI, seen on GitHub: https://github.com/tox-dev/tox/pull/4735 |
| [CVE-2026-150608](https://www.cve.org/CVERecord?id=CVE-2026-150608) | 2026-12-12 | nvm-sh | nvm | 7.1 |  |  | Anthropic's OSS Scanner, as vulnerability ANT-2026-QQHSENI8 \| Jordan Harband (https://github.com/ljharb) |
| [CVE-2026-150607](https://www.cve.org/CVERecord?id=CVE-2026-150607) | 2026-12-12 | nvm-sh | nvm | 1.8 |  |  | Anthropic's OSS Scanner, as vulnerability ANT-2026-B4Q5F9JP \| Jordan Harband (https://github.com/ljharb) |
| [CVE-2026-150605](https://www.cve.org/CVERecord?id=CVE-2026-150605) | 2026-12-12 | nvm-sh | nvm | 4.4 |  |  | Anthropic's OSS Scanner, as vulnerability ANT-2026-EXZRTATX \| Jordan Harband (https://github.com/ljharb) |
| [CVE-2026-150604](https://www.cve.org/CVERecord?id=CVE-2026-150604) | 2026-12-12 | nvm-sh | nvm | 4.1 |  |  | Anthropic's OSS Scanner, as vulnerability ANT-2026-WJUJDPM2 \| OsamaEid65 (https://github.com/OsamaEid65) \| Jordan Harband (https://github.com/ljharb) |
| [CVE-2026-150603](https://www.cve.org/CVERecord?id=CVE-2026-150603) | 2026-12-12 | nvm-sh | nvm | 7.5 |  |  | Anthropic's OSS Scanner, as vulnerability ANT-2026-XUXR5LQ4 \| Jordan Harband (https://github.com/ljharb) |
| [CVE-2026-150602](https://www.cve.org/CVERecord?id=CVE-2026-150602) | 2026-12-12 | nvm-sh | nvm | 7.1 |  |  | Anthropic's OSS Scanner, as vulnerability ANT-2026-ZF4UWQNS \| Jordan Harband (https://github.com/ljharb) |
| [CVE-2026-150601](https://www.cve.org/CVERecord?id=CVE-2026-150601) | 2026-12-12 | nvm-sh | nvm | 4.1 |  |  | Anthropic's OSS Scanner, as vulnerability ANT-2026-MNDN98RD \| Jordan Harband (https://github.com/ljharb) |
| [CVE-2026-150600](https://www.cve.org/CVERecord?id=CVE-2026-150600) | 2026-12-12 | nvm-sh | nvm | 4.1 |  |  | Anthropic's OSS Scanner, as vulnerability ANT-2026-GG4I2LOU \| Jordan Harband (https://github.com/ljharb) |
| [CVE-2026-144380](https://www.cve.org/CVERecord?id=CVE-2026-144380) | 2026-12-10 | pip | filelock | 3.3 |  |  | Anthropic finding ANT-2026-1P9AKHNH, seen on GitHub: https://github.com/tox-dev/filelock/pull/1032 |
| [CVE-2026-140264](https://www.cve.org/CVERecord?id=CVE-2026-140264) | 2026-12-10 | CISA | Malcolm | 7.5 |  |  | Found by Anthropic using Claude to study the security of open-source software, and validated by Ada Logics. |
| [CVE-2026-140180](https://www.cve.org/CVERecord?id=CVE-2026-140180) | 2026-12-10 | CISA | Malcolm | 8.1 |  |  | Found by Anthropic using Claude to study the security of open-source software, and validated by Ada Logics. |
| [CVE-2026-116611](https://www.cve.org/CVERecord?id=CVE-2026-116611) | 2026-12-10 | Red Hat | Red Hat Enterprise Linux 10 | 5.4 |  |  | Upstream acknowledges Ada Logics (Ada Logics) and Claude (Anthropic) as the original reporters. |
| [CVE-2026-97050](https://www.cve.org/CVERecord?id=CVE-2026-97050) | 2026-12-10 | Go standard library | encoding/json | 7.5 |  |  | Anthropic and Ada Logics |
| [CVE-2026-97048](https://www.cve.org/CVERecord?id=CVE-2026-97048) | 2026-12-10 | Go standard library | mime/multipart | 7.5 |  |  | Anthropic and Ada Logics |
| [GHSA-6c98-5j4p-f69x](https://github.com/pypa/virtualenv/security/advisories/GHSA-6c98-5j4p-f69x) | 2026-12-10 | pip | virtualenv | 3.1 |  |  | Anthropic finding ANT-2026-AEJDURNH, seen on GitHub: https://github.com/pypa/virtualenv/pull/3783 |
| [GHSA-q8x5-5vj8-hpr9](https://github.com/pypa/virtualenv/security/advisories/GHSA-q8x5-5vj8-hpr9) | 2026-12-10 | pip | virtualenv | 6.7 |  |  | Anthropic finding ANT-2026-ZMOCG7SF, seen on GitHub: https://github.com/pypa/virtualenv/pull/3784 |
| [CVE-2026-144283](https://www.cve.org/CVERecord?id=CVE-2026-144283) | 2026-12-09 | nodejs | node | 5.9 |  |  | Chris Rohlf in collaboration with Claude and Anthropic Research \| ShogunPanda \| aduh95 |
| [CVE-2026-133557](https://www.cve.org/CVERecord?id=CVE-2026-133557) | 2026-12-09 | NLnet Labs | Unbound | 9.3 |  |  | Ben Morris (Anthropic) \| huhpn (Independent Security Researcher) \| OpenAI Security Research |
| [CVE-2026-110801](https://www.cve.org/CVERecord?id=CVE-2026-110801) | 2026-12-08 | github.com | zitadel/zitadel | 9.1 |  |  | @Ibonok (reporter) \| @livio-a (remediation_reviewer) \| @IAM-marco (coordinator) \| @AdamKorcz (reporter) |
| [CVE-2026-110796](https://www.cve.org/CVERecord?id=CVE-2026-110796) | 2026-12-08 | github.com | zitadel/zitadel | 9.3 |  |  | @Ibonok (reporter) \| @IAM-marco (coordinator) \| @lucasdodgson (reporter) \| @livio-a (remediation_reviewer) \| @dkonis (reporter) \| @FerasTr (reporter) \| @pelegw (reporter) \| @AdamKorcz (reporter) |
| [GHSA-3j9g-mpfq-47pc](https://github.com/advisories/GHSA-3j9g-mpfq-47pc) | 2026-12-08 | @wbce-d9 | api | 6.5 |  |  |  |
| [CVE-2026-123984](https://www.cve.org/CVERecord?id=CVE-2026-123984) | 2026-12-07 | HP Inc. | HP Linux Imaging and Printing Software (HPLIP) | 6.8 |  |  | Calif.io in collaboration with Anthropic |
| [CVE-2026-123979](https://www.cve.org/CVERecord?id=CVE-2026-123979) | 2026-12-07 | HP Inc. | HP Linux Imaging and Printing Software (HPLIP) | 8.7 |  |  | Calif.io in collaboration with Anthropic |
| [CVE-2026-123978](https://www.cve.org/CVERecord?id=CVE-2026-123978) | 2026-12-07 | HP Inc. | HP Linux Imaging and Printing Software (HPLIP) | 6.9 |  |  | Calif.io in collaboration with Anthropic |
| [GHSA-2rq5-v439-p4f2](https://github.com/pypa/pipx/security/advisories/GHSA-2rq5-v439-p4f2) | 2026-12-06 | pip | pipx | 7.5 |  |  | Anthropic finding ANT-2026-LO5PBMND, seen on GitHub: https://github.com/pypa/pipx/issues/2556 |
| [GHSA-2w5v-cqm2-3hmm](https://github.com/pypa/pipx/security/advisories/GHSA-2w5v-cqm2-3hmm) | 2026-12-06 | pip | pipx | 7.5 |  |  | Anthropic finding ANT-2026-BB4C6TYQ, seen on GitHub: https://github.com/pypa/pipx/issues/2536 |
| [GHSA-5q8v-gqv3-jvf5](https://github.com/pypa/pipx/security/advisories/GHSA-5q8v-gqv3-jvf5) | 2026-12-06 | pip | pipx | 7.5 |  |  | Anthropic finding ANT-2026-K8AB2UTF, seen on GitHub: https://github.com/pypa/pipx/pull/2678 |
| [GHSA-7f7w-j9gm-m7mv](https://github.com/pypa/pipx/security/advisories/GHSA-7f7w-j9gm-m7mv) | 2026-12-06 | pip | pipx | 4.2 |  |  | Anthropic finding ANT-2026-HIJXJQJ2, seen on GitHub: https://github.com/pypa/pipx/issues/2579 |
| [GHSA-8jxm-p99r-p32v](https://github.com/pypa/pipx/security/advisories/GHSA-8jxm-p99r-p32v) | 2026-12-06 | pip | pipx | 7.5 |  |  | Anthropic finding ANT-2026-OS790GQD, seen on GitHub: https://github.com/pypa/pipx/pull/2625 |
| [GHSA-fcmq-63m7-32mr](https://github.com/pypa/pipx/security/advisories/GHSA-fcmq-63m7-32mr) | 2026-12-06 | pip | pipx | 7.5 |  |  | Anthropic finding ANT-2026-44FRANWL, seen on GitHub: https://github.com/pypa/pipx/issues/2566 |
| [GHSA-fqqf-4r42-34pg](https://github.com/pypa/pipx/security/advisories/GHSA-fqqf-4r42-34pg) | 2026-12-06 | pip | pipx | 7.5 |  |  | Anthropic finding ANT-2026-CXIV3W7D, seen on GitHub: https://github.com/pypa/pipx/issues/2538 |
| [GHSA-fw3x-j9fp-fpgv](https://github.com/pypa/pipx/security/advisories/GHSA-fw3x-j9fp-fpgv) | 2026-12-06 | pip | pipx | 7.5 |  |  | Anthropic finding ANT-2026-K1KOGJGV, seen on GitHub: https://github.com/pypa/pipx/issues/2599 |
| [CVE-2026-144404](https://www.cve.org/CVERecord?id=CVE-2026-144404) | 2026-12-03 | pip | filelock | 3.3 |  |  |  |
| [CVE-2026-144403](https://www.cve.org/CVERecord?id=CVE-2026-144403) | 2026-12-03 | pip | filelock | 2.5 |  |  |  |
| [CVE-2026-144395](https://www.cve.org/CVERecord?id=CVE-2026-144395) | 2026-12-03 | pip | filelock | 4.4 |  |  |  |
| [CVE-2026-144394](https://www.cve.org/CVERecord?id=CVE-2026-144394) | 2026-12-03 | pip | filelock | 2.2 |  |  |  |
| [CVE-2026-144393](https://www.cve.org/CVERecord?id=CVE-2026-144393) | 2026-12-03 | pip | filelock | 2.5 |  |  |  |
| [CVE-2026-144392](https://www.cve.org/CVERecord?id=CVE-2026-144392) | 2026-12-03 | pip | filelock | 3.3 |  |  |  |
| [CVE-2026-144391](https://www.cve.org/CVERecord?id=CVE-2026-144391) | 2026-12-03 | pip | filelock | 3.6 |  |  |  |
| [CVE-2026-144389](https://www.cve.org/CVERecord?id=CVE-2026-144389) | 2026-12-03 | pip | filelock | 2.5 |  |  |  |
| [CVE-2026-144388](https://www.cve.org/CVERecord?id=CVE-2026-144388) | 2026-12-03 | pip | filelock | 2.5 |  |  |  |
| [CVE-2026-144387](https://www.cve.org/CVERecord?id=CVE-2026-144387) | 2026-12-03 | pip | filelock | 3.3 |  |  |  |
| [CVE-2026-144386](https://www.cve.org/CVERecord?id=CVE-2026-144386) | 2026-12-03 | pip | filelock | 2.5 |  |  |  |
| [CVE-2026-144385](https://www.cve.org/CVERecord?id=CVE-2026-144385) | 2026-12-03 | pip | filelock | 3.6 |  |  |  |
| [CVE-2026-144384](https://www.cve.org/CVERecord?id=CVE-2026-144384) | 2026-12-03 | pip | filelock | 2.5 |  |  |  |
| [CVE-2026-144383](https://www.cve.org/CVERecord?id=CVE-2026-144383) | 2026-12-03 | pip | filelock | 3.6 |  |  |  |
| [CVE-2026-144382](https://www.cve.org/CVERecord?id=CVE-2026-144382) | 2026-12-03 | pip | filelock | 3.6 |  |  |  |
| [CVE-2026-144381](https://www.cve.org/CVERecord?id=CVE-2026-144381) | 2026-12-03 | pip | filelock | 3.6 |  |  |  |
| [CVE-2026-144353](https://www.cve.org/CVERecord?id=CVE-2026-144353) | 2026-12-03 | pip | filelock | 3.3 |  |  |  |
| [CVE-2026-144352](https://www.cve.org/CVERecord?id=CVE-2026-144352) | 2026-12-03 | pip | filelock | 3.6 |  |  |  |
| [CVE-2026-144351](https://www.cve.org/CVERecord?id=CVE-2026-144351) | 2026-12-03 | pip | filelock | 3.6 |  |  |  |
| [CVE-2026-144350](https://www.cve.org/CVERecord?id=CVE-2026-144350) | 2026-12-03 | pip | filelock | 3.6 |  |  |  |
| [CVE-2026-144341](https://www.cve.org/CVERecord?id=CVE-2026-144341) | 2026-12-03 | pip | filelock | 2.5 |  |  |  |
| [CVE-2026-144340](https://www.cve.org/CVERecord?id=CVE-2026-144340) | 2026-12-03 | pip | filelock | 4.7 |  |  |  |
| [CVE-2026-144339](https://www.cve.org/CVERecord?id=CVE-2026-144339) | 2026-12-03 | pip | filelock | 2.5 |  |  |  |
| [CVE-2026-144338](https://www.cve.org/CVERecord?id=CVE-2026-144338) | 2026-12-03 | pip | filelock | 3.3 |  |  |  |
| [CVE-2026-144336](https://www.cve.org/CVERecord?id=CVE-2026-144336) | 2026-12-03 | pip | filelock | 3.3 |  |  |  |
| [CVE-2026-144335](https://www.cve.org/CVERecord?id=CVE-2026-144335) | 2026-12-03 | pip | filelock | 4.7 |  |  |  |
| [CVE-2026-144334](https://www.cve.org/CVERecord?id=CVE-2026-144334) | 2026-12-03 | pip | filelock | 4.7 |  |  |  |
| [CVE-2026-144333](https://www.cve.org/CVERecord?id=CVE-2026-144333) | 2026-12-03 | pip | filelock | 3.3 |  |  |  |
| [CVE-2026-115490](https://www.cve.org/CVERecord?id=CVE-2026-115490) | 2026-12-03 | TrustedFirmware | Mbed TLS | 7.5 |  |  | Claude (Anthropic) and Ada Logics |
| [CVE-2026-141294](https://www.cve.org/CVERecord?id=CVE-2026-141294) | 2026-12-01 | GitroomHQ | postiz-app | 7.6 |  |  | Anthropic, PBC \| Enno Gelhaus \| Enno Gelhaus |
| [CVE-2026-141291](https://www.cve.org/CVERecord?id=CVE-2026-141291) | 2026-12-01 | GitroomHQ | postiz-app | 8.2 |  |  | Anthropic, PBC \| Enno Gelhaus \| Enno Gelhaus |
| [CVE-2026-141289](https://www.cve.org/CVERecord?id=CVE-2026-141289) | 2026-12-01 | GitroomHQ | postiz-app | 6.9 |  |  | Anthropic, PBC \| Enno Gelhaus \| Enno Gelhaus |
| [CVE-2026-141287](https://www.cve.org/CVERecord?id=CVE-2026-141287) | 2026-12-01 | GitroomHQ | postiz-app | 5.0 |  |  | Anthropic, PBC \| Enno Gelhaus \| Enno Gelhaus |
| [CVE-2026-141285](https://www.cve.org/CVERecord?id=CVE-2026-141285) | 2026-12-01 | GitroomHQ | postiz-app | 5.0 |  |  | Anthropic, PBC \| Enno Gelhaus \| Enno Gelhaus |
| [CVE-2026-141283](https://www.cve.org/CVERecord?id=CVE-2026-141283) | 2026-12-01 | GitroomHQ | postiz-app | 8.1 |  |  | Anthropic, PBC \| Enno Gelhaus \| Enno Gelhaus |
| [CVE-2026-141281](https://www.cve.org/CVERecord?id=CVE-2026-141281) | 2026-12-01 | GitroomHQ | postiz-app | 8.5 |  |  | Anthropic, PBC \| Enno Gelhaus \| Enno Gelhaus |
| [CVE-2026-123780](https://www.cve.org/CVERecord?id=CVE-2026-123780) | 2026-12-01 | OpenSSL | OpenSSL | 7.5 |  |  | Anthropic's OSS Scanner \| Areg Gasparyan \| Matt Caswell |
| [CVE-2026-120665](https://www.cve.org/CVERecord?id=CVE-2026-120665) | 2026-12-01 | OpenSSL | OpenSSL | 9.8 |  |  | Anthropic's OSS Scanner \| Laurent Gaffie (secorizon.com) \| Igor Morgenstern (Aisle Research) \| Khaled Suliman (Aisle Research) \| Sabith Saheb \| Sabith Saheb |
| [CVE-2026-115532](https://www.cve.org/CVERecord?id=CVE-2026-115532) | 2026-12-01 | illumos | illumos-gate | 6.9 |  |  | Project Glasswing \| Dan McDonald |
| [CVE-2026-115531](https://www.cve.org/CVERecord?id=CVE-2026-115531) | 2026-12-01 | illumos | illumos-gate | 2.3 |  |  | Project Glasswing \| Dan McDonald |
| [CVE-2026-115530](https://www.cve.org/CVERecord?id=CVE-2026-115530) | 2026-12-01 | illumos | illumos-gate | 6.9 |  |  | Project Glasswing \| Dan McDonald |
| [GHSA-25fg-rr6h-j853](https://github.com/tox-dev/tox/security/advisories/GHSA-25fg-rr6h-j853) | 2026-12-01 | pip | tox | 2.6 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-CJO3IQIA, seen on GitHub: https://github.com/tox-dev/tox/pull/4507 |
| [GHSA-32wg-pmq5-f6ph](https://github.com/tox-dev/tox/security/advisories/GHSA-32wg-pmq5-f6ph) | 2026-12-01 | pip | tox | 7.5 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-O1EY9D7O, seen on GitHub: https://github.com/tox-dev/tox/pull/4516 |
| [GHSA-446j-jw4w-g49p](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-446j-jw4w-g49p) | 2026-12-01 | pip | pipdeptree | 3.3 |  |  | Anthropic finding ANT-2026-Y5ZWWE5E, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/931 |
| [GHSA-46m6-vxc8-x459](https://github.com/tox-dev/tox/security/advisories/GHSA-46m6-vxc8-x459) | 2026-12-01 | pip | tox | 6.3 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-NBO1372V, seen on GitHub: https://github.com/tox-dev/tox/pull/4525 |
| [GHSA-4ch2-rc75-f96w](https://github.com/tox-dev/tox/security/advisories/GHSA-4ch2-rc75-f96w) | 2026-12-01 | pip | tox | 6.0 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-F735Q3PH, seen on GitHub: https://github.com/tox-dev/tox/pull/4489 |
| [GHSA-5r79-84x3-f5fq](https://github.com/tox-dev/tox/security/advisories/GHSA-5r79-84x3-f5fq) | 2026-12-01 | pip | tox | 2.2 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-AGD0GZEK, seen on GitHub: https://github.com/tox-dev/tox/pull/4505 |
| [GHSA-652r-w8g3-hqqx](https://github.com/tox-dev/tox/security/advisories/GHSA-652r-w8g3-hqqx) | 2026-12-01 | pip | tox | 2.6 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-DOT605OZ, seen on GitHub: https://github.com/tox-dev/tox/pull/4524 |
| [GHSA-69m7-r7gx-5f4f](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-69m7-r7gx-5f4f) | 2026-12-01 | pip | pipdeptree | 3.3 |  |  | Anthropic finding ANT-2026-DU6SLTZS, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/928 |
| [GHSA-7f9v-qph2-3pfw](https://github.com/tox-dev/tox/security/advisories/GHSA-7f9v-qph2-3pfw) | 2026-12-01 | pip | tox | 2.6 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-OO3BHH9E, seen on GitHub: https://github.com/tox-dev/tox/pull/4498 |
| [GHSA-8g3g-cp8x-2xf2](https://github.com/tox-dev/tox/security/advisories/GHSA-8g3g-cp8x-2xf2) | 2026-12-01 | pip | tox | 4.8 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-S4BSKPAU, seen on GitHub: https://github.com/tox-dev/tox/pull/4521 |
| [GHSA-8g74-rh92-9g2f](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-8g74-rh92-9g2f) | 2026-12-01 | pip | pipdeptree | 3.6 |  |  | Anthropic finding ANT-2026-V1NOTZG4, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/926 |
| [GHSA-92rh-4qvm-r7q5](https://github.com/tox-dev/tox/security/advisories/GHSA-92rh-4qvm-r7q5) | 2026-12-01 | pip | tox | 6.7 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-Z5OB1SPA, seen on GitHub: https://github.com/tox-dev/tox/pull/4504 |
| [GHSA-94cx-46r6-fg4m](https://github.com/tox-dev/tox/security/advisories/GHSA-94cx-46r6-fg4m) | 2026-12-01 | pip | tox | 5.0 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-QORU8D01, seen on GitHub: https://github.com/tox-dev/tox/pull/4499 |
| [GHSA-973j-cr58-r5j4](https://github.com/tox-dev/tox/security/advisories/GHSA-973j-cr58-r5j4) | 2026-12-01 | pip | tox | 3.3 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-T1O8ILQ9, seen on GitHub: https://github.com/tox-dev/tox/pull/4510 |
| [GHSA-9f32-7248-w2cv](https://github.com/tox-dev/tox/security/advisories/GHSA-9f32-7248-w2cv) | 2026-12-01 | pip | tox | 2.6 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-G3QS96QS, seen on GitHub: https://github.com/tox-dev/tox/pull/4500 |
| [GHSA-fr8f-x54h-mj7x](https://github.com/tox-dev/tox/security/advisories/GHSA-fr8f-x54h-mj7x) | 2026-12-01 | pip | tox | 2.2 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-0HQQH8IF, seen on GitHub: https://github.com/tox-dev/tox/pull/4488 |
| [GHSA-ghmw-qr3r-4gf7](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-ghmw-qr3r-4gf7) | 2026-12-01 | pip | pipdeptree | 7.1 |  |  | Anthropic finding ANT-2026-0L409YKS, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/924 |
| [GHSA-gr9c-rr2h-w55h](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-gr9c-rr2h-w55h) | 2026-12-01 | pip | pipdeptree | 6.7 |  |  | Anthropic finding ANT-2026-J87U1ZWC, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/922 |
| [GHSA-h3gv-qq8x-xvmx](https://github.com/tox-dev/tox/security/advisories/GHSA-h3gv-qq8x-xvmx) | 2026-12-01 | pip | tox | 3.3 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-CO80BGUP, seen on GitHub: https://github.com/tox-dev/tox/pull/4494 |
| [GHSA-hq5q-qhh5-xrhm](https://github.com/tox-dev/tox/security/advisories/GHSA-hq5q-qhh5-xrhm) | 2026-12-01 | pip | tox | 2.5 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-7S866FFY, seen on GitHub: https://github.com/tox-dev/tox/pull/4503 |
| [GHSA-hrj9-4287-r44r](https://github.com/tox-dev/tox/security/advisories/GHSA-hrj9-4287-r44r) | 2026-12-01 | pip | tox | 2.6 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-4TIG8RB7, seen on GitHub: https://github.com/tox-dev/tox/pull/4509 |
| [GHSA-jcwr-g3j5-w7jc](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-jcwr-g3j5-w7jc) | 2026-12-01 | pip | pipdeptree | 3.1 |  |  | Anthropic finding ANT-2026-S1ES3AMG, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/929 |
| [GHSA-jj6v-45f9-r696](https://github.com/tox-dev/tox/security/advisories/GHSA-jj6v-45f9-r696) | 2026-12-01 | pip | tox | 6.7 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-0OLAPE80, seen on GitHub: https://github.com/tox-dev/tox/pull/4523 |
| [GHSA-jm68-4p79-vjpq](https://github.com/tox-dev/tox/security/advisories/GHSA-jm68-4p79-vjpq) | 2026-12-01 | pip | tox | 2.6 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-ZW6DDVG8, seen on GitHub: https://github.com/tox-dev/tox/pull/4520 |
| [GHSA-jvqj-vmh8-rh5h](https://github.com/tox-dev/tox/security/advisories/GHSA-jvqj-vmh8-rh5h) | 2026-12-01 | pip | tox | 6.3 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-N8OEZZXF, seen on GitHub: https://github.com/tox-dev/tox/pull/4519 |
| [GHSA-p792-5wh6-qq5c](https://github.com/tox-dev/tox/security/advisories/GHSA-p792-5wh6-qq5c) | 2026-12-01 | pip | tox | 3.3 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-1JVTOJUQ, seen on GitHub: https://github.com/tox-dev/tox/pull/4496 |
| [GHSA-pgh2-qvrp-q4fh](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-pgh2-qvrp-q4fh) | 2026-12-01 | pip | pipdeptree | 4.7 |  |  | Anthropic finding ANT-2026-AR1TN1L1, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/925 |
| [GHSA-pjfj-p8g9-hh9q](https://github.com/tox-dev/tox/security/advisories/GHSA-pjfj-p8g9-hh9q) | 2026-12-01 | pip | tox | 2.2 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-IGSI4CEK, seen on GitHub: https://github.com/tox-dev/tox/pull/4513 |
| [GHSA-pwcj-3vgc-5j8f](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-pwcj-3vgc-5j8f) | 2026-12-01 | pip | pipdeptree | 6.7 |  |  | Anthropic finding ANT-2026-1HUVEFTO, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/923 |
| [GHSA-qf3j-8vgg-2rrg](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-qf3j-8vgg-2rrg) | 2026-12-01 | pip | pipdeptree | 3.3 |  |  | Anthropic finding ANT-2026-PVQJ6U0S, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/930 |
| [GHSA-qmw7-263r-wf3g](https://github.com/tox-dev/tox/security/advisories/GHSA-qmw7-263r-wf3g) | 2026-12-01 | pip | tox | 6.0 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-5BOG427D, seen on GitHub: https://github.com/tox-dev/tox/pull/4522 |
| [GHSA-qpvr-c299-fj87](https://github.com/tox-dev/tox/security/advisories/GHSA-qpvr-c299-fj87) | 2026-12-01 | pip | tox | 5.7 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-1MRG3L4R, seen on GitHub: https://github.com/tox-dev/tox/pull/4511 |
| [GHSA-qvr7-gm47-pc48](https://github.com/tox-dev/tox/security/advisories/GHSA-qvr7-gm47-pc48) | 2026-12-01 | pip | tox | 3.3 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-HJIG5TFO, seen on GitHub: https://github.com/tox-dev/tox/pull/4502 |
| [GHSA-r896-w2xg-246c](https://github.com/tox-dev/tox/security/advisories/GHSA-r896-w2xg-246c) | 2026-12-01 | pip | tox | 6.0 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-VAEC1Y54, seen on GitHub: https://github.com/tox-dev/tox/pull/4490 |
| [GHSA-rpq3-qxcr-j53q](https://github.com/tox-dev/tox/security/advisories/GHSA-rpq3-qxcr-j53q) | 2026-12-01 | pip | tox | 2.6 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-P40XQLAR, seen on GitHub: https://github.com/tox-dev/tox/pull/4508 |
| [GHSA-rvc4-v86f-44w7](https://github.com/tox-dev/tox/security/advisories/GHSA-rvc4-v86f-44w7) | 2026-12-01 | pip | tox | 2.6 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-Y85EGI8P, seen on GitHub: https://github.com/tox-dev/tox/pull/4497 |
| [GHSA-rx4r-9qj4-rx5v](https://github.com/tox-dev/tox/security/advisories/GHSA-rx4r-9qj4-rx5v) | 2026-12-01 | pip | tox | 3.1 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-Y53PTA2Q, seen on GitHub: https://github.com/tox-dev/tox/pull/4506 |
| [GHSA-v2f9-v2c6-c3v8](https://github.com/tox-dev/tox/security/advisories/GHSA-v2f9-v2c6-c3v8) | 2026-12-01 | pip | tox | 3.3 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-F53YALEA, seen on GitHub: https://github.com/tox-dev/tox/pull/4501 |
| [GHSA-vpjv-2446-c897](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-vpjv-2446-c897) | 2026-12-01 | pip | pipdeptree | 2.5 |  |  | Anthropic finding ANT-2026-R2JSRPFR, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/933 |
| [GHSA-w693-j59x-jf7r](https://github.com/tox-dev/tox/security/advisories/GHSA-w693-j59x-jf7r) | 2026-12-01 | pip | tox | 6.7 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-HDURO7Q5, seen on GitHub: https://github.com/tox-dev/tox/pull/4526 |
| [GHSA-wc76-w97r-gmvm](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-wc76-w97r-gmvm) | 2026-12-01 | pip | pipdeptree | 3.3 |  |  | Anthropic finding ANT-2026-0URP2MPX, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/932 |
| [GHSA-ww48-327h-hvj8](https://github.com/tox-dev/tox/security/advisories/GHSA-ww48-327h-hvj8) | 2026-12-01 | pip | tox | 2.5 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-Z57QES2X, seen on GitHub: https://github.com/tox-dev/tox/pull/4495 |
| [GHSA-x5cf-5q6w-j9mr](https://github.com/tox-dev/tox/security/advisories/GHSA-x5cf-5q6w-j9mr) | 2026-12-01 | pip | tox | 7.1 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-Z0S0IVVE, seen on GitHub: https://github.com/tox-dev/tox/pull/4512 |
| [GHSA-xxc6-7758-898f](https://github.com/tox-dev/tox/security/advisories/GHSA-xxc6-7758-898f) | 2026-12-01 | pip | tox | 2.6 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-NWIUD8K7, seen on GitHub: https://github.com/tox-dev/tox/pull/4515 |
| [CVE-2026-139219](https://www.cve.org/CVERecord?id=CVE-2026-139219) | 2026-11-30 | Linux | Linux | 7.8 |  |  |  |
| [CVE-2026-133638](https://www.cve.org/CVERecord?id=CVE-2026-133638) | 2026-11-30 | Apache Software Foundation | Apache Struts | 8.8 |  |  | Adam Korczynski of Ada Logics, for Anthropic |
| [CVE-2026-133637](https://www.cve.org/CVERecord?id=CVE-2026-133637) | 2026-11-30 | Apache Software Foundation | Apache Struts | 8.8 |  | ✅ | Adam Korczynski of Ada Logics, for Anthropic |
| [CVE-2026-100019](https://www.cve.org/CVERecord?id=CVE-2026-100019) | 2026-11-30 | Linux | Linux |  |  |  |  |
| [GHSA-8xfx-59qx-v726](https://github.com/tox-dev/python-discovery/security/advisories/GHSA-8xfx-59qx-v726) | 2026-11-30 | pip | python-discovery | 6.7 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-X5XPI5K4, seen on GitHub: https://github.com/tox-dev/python-discovery/pull/293 |
| [GHSA-h9w6-mqh5-5pg8](https://github.com/tox-dev/python-discovery/security/advisories/GHSA-h9w6-mqh5-5pg8) | 2026-11-30 | pip | python-discovery | 2.2 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-2XCH1H5T, seen on GitHub: https://github.com/tox-dev/python-discovery/pull/292 |
| [GHSA-p8w7-c877-2j45](https://github.com/tox-dev/python-discovery/security/advisories/GHSA-p8w7-c877-2j45) | 2026-11-30 | pip | python-discovery | 2.2 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-B0M9PD96, seen on GitHub: https://github.com/tox-dev/python-discovery/pull/286 |
| [GHSA-pp4f-hrw7-q6w3](https://github.com/tox-dev/python-discovery/security/advisories/GHSA-pp4f-hrw7-q6w3) | 2026-11-30 | pip | python-discovery | 6.7 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-794CGR4Y, seen on GitHub: https://github.com/tox-dev/python-discovery/pull/290 |
| [GHSA-w39f-pqpv-9599](https://github.com/tox-dev/python-discovery/security/advisories/GHSA-w39f-pqpv-9599) | 2026-11-30 | pip | python-discovery | 6.7 |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-NS23L1D8, seen on GitHub: https://github.com/tox-dev/python-discovery/pull/287 |
| [CVE-2026-132165](https://www.cve.org/CVERecord?id=CVE-2026-132165) | 2026-11-26 | Drupal | Drupal core | 8.1 |  | ✅ | Discovered by Anthropic's OSS Scanner, as vulnerability ANT-2026-GMRPK0BU \| Tyler Nighswander (tylerni7-ant) SA-CORE-2026-017 (https://www.drupal.org/sa-core-2026-017), installer reinstall -> site takeover / RCE. Exploited in the wild; in CISA KEV 2026-11-24. |
| [CVE-2026-135393](https://www.cve.org/CVERecord?id=CVE-2026-135393) | 2026-11-24 | github.com | pion/dtls | 6.9 |  |  | @JoTurk (remediation_developer) |
| [CVE-2026-135392](https://www.cve.org/CVERecord?id=CVE-2026-135392) | 2026-11-24 | github.com | pion/dtls/v3 | 8.7 |  |  | @JoTurk (remediation_developer) |
| [CVE-2026-135391](https://www.cve.org/CVERecord?id=CVE-2026-135391) | 2026-11-24 | github.com | pion/dtls/v3 | 6.9 |  |  | @JoTurk (remediation_developer) |
| [CVE-2026-135390](https://www.cve.org/CVERecord?id=CVE-2026-135390) | 2026-11-24 | github.com | pion/dtls/v2 | 7.4 |  |  | @JoTurk (remediation_developer) |
| [CVE-2026-135389](https://www.cve.org/CVERecord?id=CVE-2026-135389) | 2026-11-24 | github.com | pion/dtls/v2 | 9.1 |  |  | @JoTurk (remediation_developer) |
| [CVE-2026-135388](https://www.cve.org/CVERecord?id=CVE-2026-135388) | 2026-11-24 | github.com | pion/dtls/v3 | 9.1 |  |  | @JoTurk (remediation_developer) |
| [CVE-2026-129394](https://www.cve.org/CVERecord?id=CVE-2026-129394) | 2026-11-24 | Joomla! Project | Joomla! CMS | 7.0 |  |  | Aria Akhavan \| Ada Logics in collaboration with Anthropic |
| [CVE-2026-129381](https://www.cve.org/CVERecord?id=CVE-2026-129381) | 2026-11-24 | Joomla! Project | Joomla! CMS | 7.4 |  |  | Ada Logics in collaboration with Anthropic |
| [CVE-2026-129380](https://www.cve.org/CVERecord?id=CVE-2026-129380) | 2026-11-24 | Joomla! Project | Joomla! CMS | 8.2 |  |  | Aria Akhavan \| thb2601 \| Ada Logics in collaboration with Anthropic \| VulnCheck for Alex Williams (Pellera Technologies) |
| [CVE-2026-129378](https://www.cve.org/CVERecord?id=CVE-2026-129378) | 2026-11-24 | Joomla! Project | Joomla! CMS | 7.6 |  |  | Ada Logics in collaboration with Anthropic |
| [CVE-2026-127303](https://www.cve.org/CVERecord?id=CVE-2026-127303) | 2026-11-24 | Joomla! Project | Joomla! CMS | 8.6 |  |  | Ada Logics in collaboration with Anthropic |
| [CVE-2026-127300](https://www.cve.org/CVERecord?id=CVE-2026-127300) | 2026-11-24 | Joomla! Project | Joomla! CMS | 8.4 |  |  | Aria Akhavan \| Ada Logics in collaboration with Anthropic |
| [CVE-2026-134847](https://www.cve.org/CVERecord?id=CVE-2026-134847) | 2026-11-23 | pgjdbc | pgjdbc | 6.5 |  |  | Anthropic OSS Scanner (ANT-2026-6FX8KOK1) |
| [CVE-2026-134846](https://www.cve.org/CVERecord?id=CVE-2026-134846) | 2026-11-23 | pgjdbc | pgjdbc | 6.5 |  |  | Anthropic OSS Scanner (ANT-2026-XN4FNDUA) \| Anthropic OSS Scanner (ANT-2026-VWAJRJ3T) |
| [CVE-2026-134845](https://www.cve.org/CVERecord?id=CVE-2026-134845) | 2026-11-23 | pgjdbc | pgjdbc | 7.4 |  |  | Anthropic OSS Scanner (ANT-2026-JON5W0PA) \| Anthropic OSS Scanner (ANT-2026-CHV7PJLQ) \| Anthropic OSS Scanner (ANT-2026-QMR87C71) |
| [CVE-2026-134844](https://www.cve.org/CVERecord?id=CVE-2026-134844) | 2026-11-23 | pgjdbc | pgjdbc | 7.5 |  |  | Anthropic OSS Scanner (ANT-2026-96Q8LC5K) \| Anthropic OSS Scanner (ANT-2026-XWDO8ONS) |
| [CVE-2026-134843](https://www.cve.org/CVERecord?id=CVE-2026-134843) | 2026-11-23 | pgjdbc | pgjdbc | 7.5 |  |  | Anthropic OSS Scanner (ANT-2026-8DWVKNQB) |
| [CVE-2026-134842](https://www.cve.org/CVERecord?id=CVE-2026-134842) | 2026-11-23 | pgjdbc | pgjdbc | 8.1 |  |  | Anthropic OSS Scanner (ANT-2026-CPJGFCH9) \| Anthropic OSS Scanner (ANT-2026-H4KGSOTO) \| Anthropic OSS Scanner (ANT-2026-JZYBNC5Y) |
| [CVE-2026-134841](https://www.cve.org/CVERecord?id=CVE-2026-134841) | 2026-11-23 | pgjdbc | pgjdbc | 8.1 |  |  | Anthropic OSS Scanner (ANT-2026-F8ORRHGA) \| Anthropic OSS Scanner (ANT-2026-CSULRTN9) \| Anthropic OSS Scanner (ANT-2026-V49PY3LL) \| Anthropic OSS Scanner (ANT-2026-8HOO55D6) |
| [CVE-2026-119068](https://www.cve.org/CVERecord?id=CVE-2026-119068) | 2026-11-23 | NLnet Labs | Routinator | 7.5 |  |  | Anthropic and Ada Logics, Aymen Benlamari |
| [CVE-2026-107784](https://www.cve.org/CVERecord?id=CVE-2026-107784) | 2026-11-23 | Python Software Foundation | CPython | 6.3 |  |  | Girish Konda (https://github.com/girishkvs) \| Stan Ulbrych (https://github.com/StanFromIreland) \| Gregory P. Smith (https://github.com/gpshead) \| Ethan Furman (https://github.com/ethanfurman) Anthropic finding ANT-2026-RSL1F4AT, seen on GitHub: https://github.com/python/cpython/pull/161359 |
| [CVE-2026-86312](https://www.cve.org/CVERecord?id=CVE-2026-86312) | 2026-11-23 | Apache Software Foundation | Apache Solr | 8.8 |  |  | Andrew Rukin (Arenadata) \| Zhang Yilin \| Calif.io, in collaboration with Anthropic |
| [CVE-2026-134311](https://www.cve.org/CVERecord?id=CVE-2026-134311) | 2026-11-21 | better-auth | better-auth | 7.6 |  |  | Anthropic OSS Scanner |
| [GHSA-4hfx-g64v-g926](https://github.com/pypa/virtualenv/security/advisories/GHSA-4hfx-g64v-g926) | 2026-11-21 | pip | virtualenv | 6.7 |  |  | Anthropic finding ANT-2026-KZ4TAPY9, seen on GitHub: https://github.com/pypa/virtualenv/pull/3678 |
| [GHSA-4r23-j47m-fxqr](https://github.com/pypa/virtualenv/security/advisories/GHSA-4r23-j47m-fxqr) | 2026-11-21 | pip | virtualenv | 6.7 |  |  | Anthropic finding ANT-2026-U1GPYG3E, seen on GitHub: https://github.com/pypa/virtualenv/pull/3742 |
| [GHSA-7gcp-3594-fh5q](https://github.com/pypa/virtualenv/security/advisories/GHSA-7gcp-3594-fh5q) | 2026-11-21 | pip | virtualenv | 6.7 |  |  | Anthropic finding ANT-2026-3YPDYV5C, seen on GitHub: https://github.com/pypa/virtualenv/pull/3699 |
| [GHSA-9j8m-4gfw-64r6](https://github.com/pypa/virtualenv/security/advisories/GHSA-9j8m-4gfw-64r6) | 2026-11-21 | pip | virtualenv | 2.2 |  |  | Anthropic finding ANT-2026-ZCX2TNKX, seen on GitHub: https://github.com/pypa/virtualenv/pull/3697 |
| [GHSA-c2cw-mjv9-hrvq](https://github.com/pypa/virtualenv/security/advisories/GHSA-c2cw-mjv9-hrvq) | 2026-11-21 | pip | virtualenv | 6.7 |  |  | Anthropic finding ANT-2026-Y91OJFTQ, seen on GitHub: https://github.com/pypa/virtualenv/pull/3743 |
| [GHSA-fj4g-j5mv-5xhv](https://github.com/pypa/virtualenv/security/advisories/GHSA-fj4g-j5mv-5xhv) | 2026-11-21 | pip | virtualenv | 4.2 |  |  | Anthropic finding ANT-2026-I2PV3YKR, seen on GitHub: https://github.com/pypa/virtualenv/pull/3652 |
| [GHSA-gm75-4285-phgw](https://github.com/pypa/virtualenv/security/advisories/GHSA-gm75-4285-phgw) | 2026-11-21 | pip | virtualenv | 6.0 |  |  | Anthropic finding ANT-2026-QZDZJBPR, seen on GitHub: https://github.com/pypa/virtualenv/pull/3657 |
| [GHSA-grjx-787q-vfqc](https://github.com/pypa/virtualenv/security/advisories/GHSA-grjx-787q-vfqc) | 2026-11-21 | pip | virtualenv | 3.3 |  |  | Anthropic finding ANT-2026-2GO0UBL7, seen on GitHub: https://github.com/pypa/virtualenv/pull/3742 |
| [GHSA-gw7r-2pmr-jqmp](https://github.com/glauth/glauth/security/advisories/GHSA-gw7r-2pmr-jqmp) | 2026-11-21 | github.com | glauth/glauth/v2 |  | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-SD08VJX3) |  | @thaidn (reporter) Anthropic finding ANT-2026-SD08VJX3, seen on GitHub: https://github.com/glauth/glauth/pull/502 |
| [GHSA-h9q4-wgv4-6jq4](https://github.com/pypa/virtualenv/security/advisories/GHSA-h9q4-wgv4-6jq4) | 2026-11-21 | pip | virtualenv | 3.3 |  |  | Anthropic finding ANT-2026-174OWDGY, seen on GitHub: https://github.com/pypa/virtualenv/pull/3743 |
| [GHSA-hr4p-6hpm-2fgc](https://github.com/pypa/virtualenv/security/advisories/GHSA-hr4p-6hpm-2fgc) | 2026-11-21 | pip | virtualenv | 2.2 |  |  | Anthropic finding ANT-2026-TVB4PZHI, seen on GitHub: https://github.com/pypa/virtualenv/pull/3710 |
| [GHSA-jrpf-w3gj-g38x](https://github.com/pypa/virtualenv/security/advisories/GHSA-jrpf-w3gj-g38x) | 2026-11-21 | pip | virtualenv | 3.3 |  |  | Anthropic finding ANT-2026-3HKDKHBU, seen on GitHub: https://github.com/pypa/virtualenv/pull/3734 |
| [GHSA-mj4j-r8wr-34m4](https://github.com/pypa/virtualenv/security/advisories/GHSA-mj4j-r8wr-34m4) | 2026-11-21 | pip | virtualenv | 3.3 |  |  | Anthropic finding ANT-2026-T5GAWQOU, seen on GitHub: https://github.com/pypa/virtualenv/pull/3740 |
| [GHSA-mpf5-qw9m-mvwm](https://github.com/pypa/virtualenv/security/advisories/GHSA-mpf5-qw9m-mvwm) | 2026-11-21 | pip | virtualenv | 2.2 |  |  | Anthropic finding ANT-2026-MKJR7DE8, seen on GitHub: https://github.com/pypa/virtualenv/pull/3702 |
| [GHSA-mxvm-5w8w-p7pw](https://github.com/pypa/virtualenv/security/advisories/GHSA-mxvm-5w8w-p7pw) | 2026-11-21 | pip | virtualenv | 3.6 |  |  | Anthropic finding ANT-2026-ZC2P1M2R, seen on GitHub: https://github.com/pypa/virtualenv/pull/3737 |
| [GHSA-pm52-r82m-vfj6](https://github.com/pypa/virtualenv/security/advisories/GHSA-pm52-r82m-vfj6) | 2026-11-21 | pip | virtualenv | 6.7 |  |  | Anthropic finding ANT-2026-UHHQBFLJ, seen on GitHub: https://github.com/pypa/virtualenv/pull/3687 |
| [GHSA-rh2h-69fp-q55v](https://github.com/pypa/virtualenv/security/advisories/GHSA-rh2h-69fp-q55v) | 2026-11-21 | pip | virtualenv | 7.0 |  |  | Anthropic finding ANT-2026-IW0NZ7IC, seen on GitHub: https://github.com/pypa/virtualenv/pull/3716 |
| [GHSA-rq56-gqmj-pggp](https://github.com/pypa/virtualenv/security/advisories/GHSA-rq56-gqmj-pggp) | 2026-11-21 | pip | virtualenv | 3.3 |  |  | Anthropic finding ANT-2026-R0P6K4W4, seen on GitHub: https://github.com/pypa/virtualenv/pull/3716 |
| [GHSA-vg73-7844-8q8g](https://github.com/pypa/virtualenv/security/advisories/GHSA-vg73-7844-8q8g) | 2026-11-21 | pip | virtualenv | 3.3 |  |  | Anthropic finding ANT-2026-2DOJ5V6M, seen on GitHub: https://github.com/pypa/virtualenv/pull/3699 |
| [GHSA-vmhf-2rcw-c624](https://github.com/pypa/virtualenv/security/advisories/GHSA-vmhf-2rcw-c624) | 2026-11-21 | pip | virtualenv | 4.5 |  |  | Anthropic finding ANT-2026-0QH3KBIN, seen on GitHub: https://github.com/pypa/virtualenv/pull/3699 |
| [GHSA-4p3q-7xqp-44p3](https://github.com/tox-dev/platformdirs/security/advisories/GHSA-4p3q-7xqp-44p3) | 2026-11-20 | pip | platformdirs |  |  |  | Anthropic finding ANT-2026-BWXQR07D, seen on GitHub: https://github.com/tox-dev/platformdirs/pull/740 |
| [GHSA-78qq-84qg-968h](https://github.com/tox-dev/platformdirs/security/advisories/GHSA-78qq-84qg-968h) | 2026-11-20 | pip | platformdirs |  |  |  | Anthropic finding ANT-2026-QRHV95GF, seen on GitHub: https://github.com/tox-dev/platformdirs/pull/736 |
| [GHSA-ggmg-qh8f-3rmp](https://github.com/tox-dev/platformdirs/security/advisories/GHSA-ggmg-qh8f-3rmp) | 2026-11-20 | pip | platformdirs |  |  |  | Anthropic finding ANT-2026-39B4W1ZP, seen on GitHub: https://github.com/tox-dev/platformdirs/pull/742 |
| [GHSA-hmrg-wv52-6x3p](https://github.com/tox-dev/platformdirs/security/advisories/GHSA-hmrg-wv52-6x3p) | 2026-11-20 | pip | platformdirs |  |  |  | Anthropic finding ANT-2026-V3F4E9KD, seen on GitHub: https://github.com/tox-dev/platformdirs/pull/733 |
| [GHSA-j8g5-qxg4-73h9](https://github.com/tox-dev/platformdirs/security/advisories/GHSA-j8g5-qxg4-73h9) | 2026-11-20 | pip | platformdirs |  |  |  | Anthropic finding ANT-2026-1P64WKPE, seen on GitHub: https://github.com/tox-dev/platformdirs/pull/735 |
| [GHSA-jx8q-xj7h-79h3](https://github.com/tox-dev/platformdirs/security/advisories/GHSA-jx8q-xj7h-79h3) | 2026-11-20 | pip | platformdirs |  |  |  | Anthropic finding ANT-2026-03MGT4MY, seen on GitHub: https://github.com/tox-dev/platformdirs/pull/737 |
| [GHSA-m55w-f6r6-9w9r](https://github.com/tox-dev/platformdirs/security/advisories/GHSA-m55w-f6r6-9w9r) | 2026-11-20 | pip | platformdirs |  |  |  | Anthropic finding ANT-2026-D44L0U0D, seen on GitHub: https://github.com/tox-dev/platformdirs/pull/734 |
| [GHSA-mwcv-237q-3874](https://github.com/tox-dev/platformdirs/security/advisories/GHSA-mwcv-237q-3874) | 2026-11-20 | pip | platformdirs |  |  |  | Anthropic finding ANT-2026-A717AWYP, seen on GitHub: https://github.com/tox-dev/platformdirs/pull/739 |
| [GHSA-pcvr-9h68-jv86](https://github.com/tox-dev/platformdirs/security/advisories/GHSA-pcvr-9h68-jv86) | 2026-11-20 | pip | platformdirs |  |  |  | Anthropic finding ANT-2026-JZUN6M3K, seen on GitHub: https://github.com/tox-dev/platformdirs/pull/741 |
| [GHSA-r546-q72c-xvmc](https://github.com/tox-dev/platformdirs/security/advisories/GHSA-r546-q72c-xvmc) | 2026-11-20 | pip | platformdirs |  |  |  | Anthropic finding ANT-2026-45XOWMVV, seen on GitHub: https://github.com/tox-dev/platformdirs/pull/738 |
| [CVE-2026-133245](https://www.cve.org/CVERecord?id=CVE-2026-133245) | 2026-11-19 | inikulin | parse5 | 8.7 |  |  | Joshua Rogers \| Anthropic \| Felix Boehm |
| [CVE-2026-133244](https://www.cve.org/CVERecord?id=CVE-2026-133244) | 2026-11-19 | inikulin | parse5 | 5.3 |  |  | Joshua Rogers \| Anthropic \| Felix Boehm |
| [CVE-2026-129474](https://www.cve.org/CVERecord?id=CVE-2026-129474) | 2026-11-19 | PHP Group | PHP | 9.2 |  |  | Adam Korcz (Ada Logics / Anthropic) \| Arnaud Le Blanc \| Jakub Zelenka |
| [CVE-2026-129289](https://www.cve.org/CVERecord?id=CVE-2026-129289) | 2026-11-19 | PHP Group | PHP | 9.2 |  | ✅ | Stephan Lipp (Ada Logics / Anthropic) \| David Korczynski (Ada Logics / Anthropic) \| Aviral Srivastava \| Jakub Zelenka \| Ondřej Surý \| Arnaud Le Blanc |
| [CVE-2026-127960](https://www.cve.org/CVERecord?id=CVE-2026-127960) | 2026-11-19 | PHP Group | PHP | 8.7 |  |  | benzdeus \| Stephan Lipp (Ada Logics / Anthropic) \| Jakub Zelenka \| Arnaud Le Blanc |
| [CVE-2026-62257](https://www.cve.org/CVERecord?id=CVE-2026-62257) | 2026-11-19 | samtools | htslib | 8.8 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-H4RM2RMD) |  | Anthropic |
| [GHSA-fv5q-88h2-r825](https://github.com/pytest-dev/pytest-env/security/advisories/GHSA-fv5q-88h2-r825) | 2026-11-19 | pip | pytest-env | 2.6 |  |  | Anthropic finding ANT-2026-359WQ8C1, seen on GitHub: https://github.com/pytest-dev/pytest-env/pull/353 |
| [GHSA-qp92-6qfc-m3qp](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-qp92-6qfc-m3qp) | 2026-11-19 | @cdxgen | cdxgen |  |  |  | Anthropic finding ANT-2026-D44OIDDZ, seen on GitHub: https://github.com/cdxgen/cdxgen/pull/4881 |
| [GHSA-wjv6-g8fv-jpx8](https://github.com/pytest-dev/pytest-env/security/advisories/GHSA-wjv6-g8fv-jpx8) | 2026-11-19 | pip | pytest-env | 2.6 |  |  | Anthropic finding ANT-2026-3ZPMZ8RN, seen on GitHub: https://github.com/pytest-dev/pytest-env/pull/354 |
| [CVE-2026-121482](https://www.cve.org/CVERecord?id=CVE-2026-121482) | 2026-11-18 | OpenSSL | OpenSSL | 7.5 |  |  | Alex Gaynor (Anthropic) \| Neil Horman |
| [CVE-2026-129512](https://www.cve.org/CVERecord?id=CVE-2026-129512) | 2026-11-17 | Apache Software Foundation | Apache log4net | 5.3 |  |  | The Apache Software Foundation \| Anthropic OSS Scanner \| Jan Friedrich |
| [CVE-2026-129511](https://www.cve.org/CVERecord?id=CVE-2026-129511) | 2026-11-17 | Apache Software Foundation | Apache log4net | 5.3 |  |  | The Apache Software Foundation \| Anthropic OSS Scanner \| Jan Friedrich |
| [CVE-2026-129510](https://www.cve.org/CVERecord?id=CVE-2026-129510) | 2026-11-17 | Apache Software Foundation | Apache log4net | 5.3 |  |  | The Apache Software Foundation \| Anthropic OSS Scanner \| Jan Friedrich |
| [GHSA-68gv-pm6q-2prp](https://github.com/pytest-dev/pytest-env/security/advisories/GHSA-68gv-pm6q-2prp) | 2026-11-17 | pip | pytest-env | 2.6 |  |  | Anthropic finding ANT-2026-5FWSIIT0, seen on GitHub: https://github.com/pytest-dev/pytest-env/pull/335 |
| [CVE-2026-106535](https://www.cve.org/CVERecord?id=CVE-2026-106535) | 2026-11-16 | The Document Foundation | libvisio | 5.4 |  |  | Claude, found by Anthropic using agents to study the security of open-source projects \| Ada Logics, validating and reporting \| Caolán McNamara of Collabora Productivity |
| [CVE-2026-101933](https://www.cve.org/CVERecord?id=CVE-2026-101933) | 2026-11-16 | The Document Foundation | LibreOffice | 5.4 |  |  | Claude, found by Anthropic using agents to study the security of open-source projects \| Ada Logics, validating and reporting \| Caolán McNamara of Collabora Productivity |
| [CVE-2026-101930](https://www.cve.org/CVERecord?id=CVE-2026-101930) | 2026-11-16 | The Document Foundation | LibreOffice | 8.5 |  |  | Claude, found by Anthropic using agents to study the security of open-source projects \| Ada Logics, validating and reporting \| Caolán McNamara of Collabora Productivity |
| [CVE-2026-101929](https://www.cve.org/CVERecord?id=CVE-2026-101929) | 2026-11-16 | The Document Foundation | LibreOffice | 5.4 |  |  | Claude, found by Anthropic using agents to study the security of open-source projects \| Ada Logics, validating and reporting \| Caolán McNamara of Collabora Productivity |
| [CVE-2026-101352](https://www.cve.org/CVERecord?id=CVE-2026-101352) | 2026-11-16 | The Document Foundation | LibreOffice | 8.5 |  |  | Claude, found by Anthropic using agents to study the security of open-source projects \| Ada Logics, validating and reporting \| truff working with TrendAI Zero Day Initiative \| Caolán McNamara of Collabora Productivity |
| [CVE-2026-100101](https://www.cve.org/CVERecord?id=CVE-2026-100101) | 2026-11-16 | The Document Foundation | LibreOffice | 8.4 |  |  | Claude, found by Anthropic using agents to study the security of open-source projects \| Ada Logics, validating and reporting \| Caolán McNamara of Collabora Productivity |
| [CVE-2026-98100](https://www.cve.org/CVERecord?id=CVE-2026-98100) | 2026-11-16 | The Document Foundation | LibreOffice | 5.4 |  |  | Claude, found by Anthropic using agents to study the security of open-source projects \| Ada Logics, validating and reporting \| Anonymous working with TrendAI Zero Day Initiative \| Caolán McNamara of Collabora Productivity |
| [CVE-2026-97999](https://www.cve.org/CVERecord?id=CVE-2026-97999) | 2026-11-16 | The Document Foundation | LibreOffice | 5.4 |  |  | Claude, found by Anthropic using agents to study the security of open-source projects \| Ada Logics, validating and reporting \| Caolán McNamara of Collabora Productivity |
| [CVE-2026-97894](https://www.cve.org/CVERecord?id=CVE-2026-97894) | 2026-11-16 | The Document Foundation | LibreOffice | 5.4 |  |  | Claude, found by Anthropic using agents to study the security of open-source projects \| Ada Logics, validating and reporting \| Caolán McNamara of Collabora Productivity |
| [CVE-2026-97892](https://www.cve.org/CVERecord?id=CVE-2026-97892) | 2026-11-16 | The Document Foundation | LibreOffice | 5.4 |  |  | Claude, found by Anthropic using agents to study the security of open-source projects \| Ada Logics, validating and reporting \| Caolán McNamara of Collabora Productivity |
| [CVE-2026-84443](https://www.cve.org/CVERecord?id=CVE-2026-84443) | 2026-11-16 | The Document Foundation | LibreOffice | 8.5 |  |  | Claude, found by Anthropic using agents to study the security of open-source projects \| Ada Logics, validating and reporting \| Thomas Rinsma and Edoardo Geraci from Codean Labs \| Caolán McNamara of Collabora Productivity |
| [GHSA-rv8v-p9hj-m22f](https://github.com/tox-dev/turbohtml/security/advisories/GHSA-rv8v-p9hj-m22f) | 2026-11-16 | pip | turbohtml |  |  |  | Anthropic finding ANT-2026-0MSECGOS, seen on GitHub: https://github.com/tox-dev/turbohtml/issues/2760 |
| [GHSA-vmpg-j965-p82x](https://github.com/tox-dev/turbohtml/security/advisories/GHSA-vmpg-j965-p82x) | 2026-11-16 | pip | turbohtml |  |  |  | Anthropic finding ANT-2026-YK4DXXY3, seen on GitHub: https://github.com/tox-dev/turbohtml/issues/2821 |
| [CVE-2026-128072](https://www.cve.org/CVERecord?id=CVE-2026-128072) | 2026-11-13 | @nuxt | webpack-builder | 3.1 |  |  |  |
| [CVE-2026-120221](https://www.cve.org/CVERecord?id=CVE-2026-120221) | 2026-11-13 | frrouting | frrouting | 8.2 |  |  | Nageswara Soma <nsoma@cisco.com> (not reported as security issue) \| Anthropic OSS-scanner (re-report, ANT-2026-X4QI9LP4) |
| [GHSA-w6h8-55ch-5h4h](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-w6h8-55ch-5h4h) | 2026-11-13 | @cdxgen | cdxgen | 4.3 |  |  | Anthropic finding ANT-2026-05EAXBFD, seen on GitHub: https://github.com/cdxgen/cdxgen/issues/4789 |
| [CVE-2026-128067](https://www.cve.org/CVERecord?id=CVE-2026-128067) | 2026-11-12 | pip | Pillow | 8.4 |  |  | @carlini (reporter) |
| [CVE-2026-128066](https://www.cve.org/CVERecord?id=CVE-2026-128066) | 2026-11-12 | pip | Pillow | 8.7 |  |  | @LittlehamsterXu (reporter) \| @toporone (reporter) |
| [CVE-2026-120154](https://www.cve.org/CVERecord?id=CVE-2026-120154) | 2026-11-12 | n/a | PostgreSQL | 4.3 |  |  | The PostgreSQL project thanks Peter Geoghegan, Zsolt Parragi, Only see myself, Nicholas Carlini, Joao Detomini, Josef Šimánek, and Qing Xu for reporting this problem. |
| [CVE-2026-120153](https://www.cve.org/CVERecord?id=CVE-2026-120153) | 2026-11-12 | n/a | PostgreSQL | 7.2 |  |  | The PostgreSQL project thanks Anthropic OSS program, Sven Klemm, and Aaron chen for reporting this problem. |
| [CVE-2026-120151](https://www.cve.org/CVERecord?id=CVE-2026-120151) | 2026-11-12 | n/a | PostgreSQL | 8.8 |  |  | The PostgreSQL project thanks Claude and Ada Logics for reporting this problem. |
| [CVE-2026-120150](https://www.cve.org/CVERecord?id=CVE-2026-120150) | 2026-11-12 | n/a | PostgreSQL | 8.8 |  |  | The PostgreSQL project thanks Claude and Ada Logics for reporting this problem. |
| [CVE-2026-120033](https://www.cve.org/CVERecord?id=CVE-2026-120033) | 2026-11-12 | frrouting | frrouting | 6.0 |  |  | Srinivasan Koona Lokabiraman <srinivasan@nexthop.ai> (not reported as security issue) \| Anthropic OSS-scanner (re-report, ANT-2026-GSLEN9XB) |
| [CVE-2026-116326](https://www.cve.org/CVERecord?id=CVE-2026-116326) | 2026-11-12 | n/a | PostgreSQL | 8.8 |  |  | The PostgreSQL project thanks Dwij Mehta, Ngoc Trần, and Anthropic OSS program for reporting this problem. |
| [CVE-2026-116325](https://www.cve.org/CVERecord?id=CVE-2026-116325) | 2026-11-12 | n/a | PostgreSQL | 8.0 |  |  | The PostgreSQL project thanks Anthropic OSS program for reporting this problem. |
| [CVE-2026-116323](https://www.cve.org/CVERecord?id=CVE-2026-116323) | 2026-11-12 | n/a | PostgreSQL | 8.8 |  |  | The PostgreSQL project thanks Anthropic OSS program for reporting this problem. |
| [CVE-2026-116322](https://www.cve.org/CVERecord?id=CVE-2026-116322) | 2026-11-12 | n/a | PostgreSQL | 5.3 |  |  | The PostgreSQL project thanks Anthropic OSS program for reporting this problem. |
| [CVE-2026-116321](https://www.cve.org/CVERecord?id=CVE-2026-116321) | 2026-11-12 | n/a | PostgreSQL | 4.3 |  |  | The PostgreSQL project thanks Anthropic OSS program for reporting this problem. |
| [CVE-2026-116320](https://www.cve.org/CVERecord?id=CVE-2026-116320) | 2026-11-12 | n/a | PostgreSQL | 8.8 |  |  | The PostgreSQL project thanks Anthropic OSS program for reporting this problem. |
| [CVE-2026-116319](https://www.cve.org/CVERecord?id=CVE-2026-116319) | 2026-11-12 | n/a | PostgreSQL | 8.8 |  |  | The PostgreSQL project thanks Anthropic OSS program for reporting this problem. |
| [CVE-2026-116318](https://www.cve.org/CVERecord?id=CVE-2026-116318) | 2026-11-12 | n/a | PostgreSQL | 8.8 |  |  | The PostgreSQL project thanks Anthropic OSS program, Sarath Kumar, and Nikolay Samokhvalov for reporting this problem. |
| [CVE-2026-116317](https://www.cve.org/CVERecord?id=CVE-2026-116317) | 2026-11-12 | n/a | PostgreSQL | 8.8 |  |  | The PostgreSQL project thanks Anthropic OSS program for reporting this problem. |
| [CVE-2026-116316](https://www.cve.org/CVERecord?id=CVE-2026-116316) | 2026-11-12 | n/a | PostgreSQL | 8.8 |  |  | The PostgreSQL project thanks Anthropic OSS program for reporting this problem. |
| [CVE-2026-116315](https://www.cve.org/CVERecord?id=CVE-2026-116315) | 2026-11-12 | n/a | PostgreSQL | 8.8 |  |  | The PostgreSQL project thanks Anthropic OSS program for reporting this problem. |
| [CVE-2026-116313](https://www.cve.org/CVERecord?id=CVE-2026-116313) | 2026-11-12 | n/a | PostgreSQL | 7.2 |  |  | The PostgreSQL project thanks Anthropic OSS program for reporting this problem. |
| [CVE-2026-116311](https://www.cve.org/CVERecord?id=CVE-2026-116311) | 2026-11-12 | n/a | PostgreSQL | 5.4 |  |  | The PostgreSQL project thanks Zsolt Parragi and Anthropic OSS program for reporting this problem. |
| [CVE-2026-116308](https://www.cve.org/CVERecord?id=CVE-2026-116308) | 2026-11-12 | n/a | PostgreSQL | 4.3 |  |  | The PostgreSQL project thanks Anthropic OSS program for reporting this problem. |
| [CVE-2026-116303](https://www.cve.org/CVERecord?id=CVE-2026-116303) | 2026-11-12 | n/a | PostgreSQL | 3.1 |  |  | The PostgreSQL project thanks Filip Janus and Anthropic OSS program for reporting this problem. |
| [CVE-2026-6460](https://www.cve.org/CVERecord?id=CVE-2026-6460) | 2026-11-12 | n/a | PostgreSQL | 8.8 |  |  | The PostgreSQL project thanks Andrew Gierth, Alexander Lakhin, Francesco Verardi, Hcamael, Tomer Fichman, OpenAI Security Research Team, Mehmet Ince @mdisec, Bryan Green, Sumedh Pathak, Nicholas Carlini, Sergey Shinderuk, Yuxiao Guo, Nikhil Sontakke, Stephan Lipp, and Daniel Bakker for reporting this problem. |
| [GHSA-mmhh-p37m-v88f](https://github.com/python-social-auth/social-app-django/security/advisories/GHSA-mmhh-p37m-v88f) | 2026-11-12 | pip | social-auth-app-django |  |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-FL8Q9RKM, seen on GitHub: https://github.com/python-social-auth/social-docs/pull/621 |
| [CVE-2026-123875](https://www.cve.org/CVERecord?id=CVE-2026-123875) | 2026-11-11 | nodejs | node | 5.9 |  |  | Chris Rohlf in collaboration with Claude and Anthropic Research \| mcollina \| aduh95 |
| [CVE-2026-123874](https://www.cve.org/CVERecord?id=CVE-2026-123874) | 2026-11-11 | nodejs | node | 7.5 |  |  | Chris Rohlf in collaboration with Claude and Anthropic Research \| mcollina \| UlisesGascon \| aduh95 |
| [CVE-2026-123864](https://www.cve.org/CVERecord?id=CVE-2026-123864) | 2026-11-11 | nodejs | node | 8.1 |  |  | Chris Rohlf in collaboration with Claude and Anthropic Research \| mcollina \| ShogunPanda \| pimterry \| aduh95 |
| [CVE-2026-123863](https://www.cve.org/CVERecord?id=CVE-2026-123863) | 2026-11-11 | nodejs | node | 8.2 |  |  | Chris Rohlf in collaboration with Claude and Anthropic Research \| mcollina \| UlisesGascon \| pimterry \| ronag \| aduh95 |
| [CVE-2026-123862](https://www.cve.org/CVERecord?id=CVE-2026-123862) | 2026-11-11 | nodejs | node | 2.9 |  |  | Chris Rohlf in collaboration with Claude and Anthropic Research \| mcollina \| UlisesGascon \| aduh95 |
| [CVE-2026-119618](https://www.cve.org/CVERecord?id=CVE-2026-119618) | 2026-11-11 | Apache Software Foundation | Apache HTTP Server | 8.1 |  | ✅ | Anthropic's OSS Scanner, as vulnerability ANT-2026-MAPKT6MZ \| Anthony Weems and Simon Scannell of the Google Cloud Vulnerability Research |
| [CVE-2026-126080](https://www.cve.org/CVERecord?id=CVE-2026-126080) | 2026-11-10 | rubygems | activesupport | 7.5 |  |  | @Igneous (finder) |
| [CVE-2026-126079](https://www.cve.org/CVERecord?id=CVE-2026-126079) | 2026-11-10 | rubygems | actionview | 6.1 |  |  |  |
| [CVE-2026-126078](https://www.cve.org/CVERecord?id=CVE-2026-126078) | 2026-11-10 | rubygems | actionview | 6.1 |  |  |  |
| [CVE-2026-126074](https://www.cve.org/CVERecord?id=CVE-2026-126074) | 2026-11-10 | rubygems | activestorage | 4.3 |  |  |  |
| [CVE-2026-126073](https://www.cve.org/CVERecord?id=CVE-2026-126073) | 2026-11-10 | rubygems | actionpack | 4.8 |  |  |  |
| [CVE-2026-126072](https://www.cve.org/CVERecord?id=CVE-2026-126072) | 2026-11-10 | rubygems | actionpack | 5.9 |  |  |  |
| [CVE-2026-126071](https://www.cve.org/CVERecord?id=CVE-2026-126071) | 2026-11-10 | rubygems | activestorage | 5.3 |  |  |  |
| [CVE-2026-119192](https://www.cve.org/CVERecord?id=CVE-2026-119192) | 2026-11-10 | npm | node-forge | 7.5 |  |  | @Brechard (remediation_developer) \| @orenyomtov (finder) |
| [CVE-2026-119610](https://www.cve.org/CVERecord?id=CVE-2026-119610) | 2026-11-09 | Red Hat | Red Hat Enterprise Linux 10 | 8.2 |  |  | Upstream acknowledges Ada Logics (Ada Logics) and Claude (Anthropic) as the original reporters. |
| [GHSA-7hp7-mg7x-hww4](https://github.com/web-token/jwt-framework/security/advisories/GHSA-7hp7-mg7x-hww4) | 2026-11-08 | web-token | jwt-library |  |  |  | @oss-scanner (reporter) Anthropic finding ANT-2026-GVIDATLB, seen on GitHub: https://github.com/web-token/jwt-framework/issues/774 |
| [CVE-2026-107124](https://www.cve.org/CVERecord?id=CVE-2026-107124) | 2026-11-06 | Red Hat | Red Hat Build of Keycloak | 6.4 |  |  | Red Hat would like to thank Adam Korczynski (Ada Logics Ltd) and Anthropic for reporting this issue. |
| [CVE-2026-76181](https://www.cve.org/CVERecord?id=CVE-2026-76181) | 2026-11-05 | The Document Foundation | LibreOffice | 5.4 |  |  | Claude, found by Anthropic using agents to study the security of open-source projects \| Ada Logics, validating and reporting \| Anonymous working with TrendAI Zero Day Initiative \| Caolán McNamara of Collabora Productivity |
| [CVE-2026-121751](https://www.cve.org/CVERecord?id=CVE-2026-121751) | 2026-11-04 | nvm-sh | nvm | 2.1 |  |  | Anthropic's OSS Scanner, as vulnerabilities ANT-2026-0GXXE91V and ANT-2026-31ZIEY85 \| Adel Assakaf (https://github.com/assakafpix) \| Jordan Harband (https://github.com/ljharb) |
| [CVE-2026-121750](https://www.cve.org/CVERecord?id=CVE-2026-121750) | 2026-11-04 | nvm-sh | nvm | 2.1 |  |  | Anthropic's OSS Scanner, as vulnerability ANT-2026-7NCT51FE \| Jordan Harband (https://github.com/ljharb) |
| [CVE-2026-121749](https://www.cve.org/CVERecord?id=CVE-2026-121749) | 2026-11-04 | nvm-sh | nvm | 4.6 |  |  | Anthropic's OSS Scanner, as vulnerability ANT-2026-EN9DM7WC \| Jordan Harband (https://github.com/ljharb) |
| [CVE-2026-121748](https://www.cve.org/CVERecord?id=CVE-2026-121748) | 2026-11-04 | nvm-sh | nvm | 1.8 |  |  | Anthropic's OSS Scanner, as vulnerability ANT-2026-WYRTKBQ5 \| Jordan Harband (https://github.com/ljharb) |
| [CVE-2026-121747](https://www.cve.org/CVERecord?id=CVE-2026-121747) | 2026-11-04 | nvm-sh | nvm | 6.7 |  |  | Anthropic's OSS Scanner, as vulnerability ANT-2026-G9REVGKT \| d3doxp (https://github.com/d3doxp) \| Jordan Harband (https://github.com/ljharb) |
| [CVE-2026-121746](https://www.cve.org/CVERecord?id=CVE-2026-121746) | 2026-11-04 | nvm-sh | nvm | 6.7 |  |  | Adel Assakaf (https://github.com/assakafpix) \| Anthropic's OSS Scanner, as part of vulnerability ANT-2026-G9REVGKT \| Jordan Harband (https://github.com/ljharb) |
| [CVE-2026-121745](https://www.cve.org/CVERecord?id=CVE-2026-121745) | 2026-11-04 | nvm-sh | nvm | 2.0 |  |  | Anthropic's OSS Scanner, as vulnerability ANT-2026-540RL2U6 \| Jordan Harband (https://github.com/ljharb) |
| [CVE-2026-119776](https://www.cve.org/CVERecord?id=CVE-2026-119776) | 2026-11-04 | frrouting | frrouting | 6.1 |  |  | Bing Shui <bingshui@smail.nju.edu.cn> (not reported as security issue) \| Anthropic OSS-scanner (re-report, ANT-2026-N0E1INIV) |
| [CVE-2026-102704](https://www.cve.org/CVERecord?id=CVE-2026-102704) | 2026-11-04 | Xen | Xen | 4.4 |  |  | This issue was discovered by Anthropic using Claude, then validated by Stephan Lipp of Ada Logics.  It was then independently reported by the CodeAnt AI Security Research Team. |
| [CVE-2026-102703](https://www.cve.org/CVERecord?id=CVE-2026-102703) | 2026-11-04 | Xen | Xen | 4.4 |  |  | This issue was discovered by Anthropic using Claude, then validated by Stephan Lipp of Ada Logics.  It was then independently reported by the CodeAnt AI Security Research Team. |
| [CVE-2026-90629](https://www.cve.org/CVERecord?id=CVE-2026-90629) | 2026-11-04 | Apache Software Foundation | Apache OpenOffice | 7.3 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-CRFDC4JM) |  | Anthropic and Ada Logics |
| [CVE-2026-90628](https://www.cve.org/CVERecord?id=CVE-2026-90628) | 2026-11-04 | Apache Software Foundation | Apache OpenOffice | 7.3 |  |  | Anthropic and Ada Logics |
| [CVE-2026-90626](https://www.cve.org/CVERecord?id=CVE-2026-90626) | 2026-11-04 | Apache Software Foundation | Apache OpenOffice | 7.3 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-J00S1S9Y) |  | Anthropic and Ada Logics |
| [CVE-2026-90624](https://www.cve.org/CVERecord?id=CVE-2026-90624) | 2026-11-04 | Apache Software Foundation | Apache OpenOffice | 7.3 |  |  | Anonymous working with TrendAI Zero Day Initiative \| Anthropic and Ada Logics |
| [CVE-2026-59267](https://www.cve.org/CVERecord?id=CVE-2026-59267) | 2026-11-04 | Apache Software Foundation | Apache OpenOffice | 5.8 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-8FZYKRTH) |  | Trail of Bits, in collaboration with Anthropic |
| [GHSA-2jmw-r89g-9cgw](https://github.com/tox-dev/python-discovery/security/advisories/GHSA-2jmw-r89g-9cgw) | 2026-11-03 | pip | python-discovery | 6.7 |  |  | Anthropic finding ANT-2026-T96K7JXU, seen on GitHub: https://github.com/tox-dev/python-discovery/pull/206 |
| [GHSA-4g3x-jm5r-x4qp](https://github.com/tox-dev/python-discovery/security/advisories/GHSA-4g3x-jm5r-x4qp) | 2026-11-03 | pip | python-discovery | 6.7 |  |  | Anthropic finding ANT-2026-YKKUJR8L, seen on GitHub: https://github.com/tox-dev/python-discovery/issues/202 |
| [GHSA-6f2v-wgxq-cjgm](https://github.com/tox-dev/python-discovery/security/advisories/GHSA-6f2v-wgxq-cjgm) | 2026-11-03 | pip | python-discovery | 6.7 |  |  | Anthropic finding ANT-2026-CM0QSLVR, seen on GitHub: https://github.com/tox-dev/python-discovery/pull/210 |
| [GHSA-828q-59cf-rgp5](https://github.com/tox-dev/python-discovery/security/advisories/GHSA-828q-59cf-rgp5) | 2026-11-03 | pip | python-discovery | 7.0 |  |  | Anthropic finding ANT-2026-XQVCZ8E5, seen on GitHub: https://github.com/tox-dev/python-discovery/issues/200 |
| [GHSA-82vc-9vh8-c844](https://github.com/tox-dev/python-discovery/security/advisories/GHSA-82vc-9vh8-c844) | 2026-11-03 | pip | python-discovery | 6.7 |  |  | Anthropic finding ANT-2026-LHUOM9M1, seen on GitHub: https://github.com/tox-dev/python-discovery/pull/213 |
| [GHSA-8qjg-m544-m2r9](https://github.com/tox-dev/python-discovery/security/advisories/GHSA-8qjg-m544-m2r9) | 2026-11-03 | pip | python-discovery | 6.7 |  |  | Anthropic finding ANT-2026-TKSZQ34K, seen on GitHub: https://github.com/tox-dev/python-discovery/pull/205 |
| [GHSA-c9vx-gr9v-mw7f](https://github.com/tox-dev/python-discovery/security/advisories/GHSA-c9vx-gr9v-mw7f) | 2026-11-03 | pip | python-discovery | 2.5 |  |  | Anthropic finding ANT-2026-HK25S1M7, seen on GitHub: https://github.com/tox-dev/python-discovery/issues/194 |
| [GHSA-fhwm-j4g4-mgcj](https://github.com/tox-dev/python-discovery/security/advisories/GHSA-fhwm-j4g4-mgcj) | 2026-11-03 | pip | python-discovery | 4.4 |  |  | Anthropic finding ANT-2026-0JRI1J0P, seen on GitHub: https://github.com/tox-dev/python-discovery/pull/211 |
| [GHSA-fp4v-735f-2cpw](https://github.com/tox-dev/python-discovery/security/advisories/GHSA-fp4v-735f-2cpw) | 2026-11-03 | pip | python-discovery | 4.4 |  |  | Anthropic finding ANT-2026-VGW4GWQT, seen on GitHub: https://github.com/tox-dev/python-discovery/pull/214 |
| [GHSA-gcrp-r23f-7vc6](https://github.com/tox-dev/python-discovery/security/advisories/GHSA-gcrp-r23f-7vc6) | 2026-11-03 | pip | python-discovery | 6.7 |  |  | Anthropic finding ANT-2026-KHIWVYIK, seen on GitHub: https://github.com/tox-dev/python-discovery/pull/208 |
| [GHSA-gh83-4x8h-mw58](https://github.com/tox-dev/python-discovery/security/advisories/GHSA-gh83-4x8h-mw58) | 2026-11-03 | pip | python-discovery | 6.7 |  |  | Anthropic finding ANT-2026-NWCJ24KD, seen on GitHub: https://github.com/tox-dev/python-discovery/pull/212 |
| [GHSA-jc2v-76fw-vpp4](https://github.com/tox-dev/python-discovery/security/advisories/GHSA-jc2v-76fw-vpp4) | 2026-11-03 | pip | python-discovery | 6.7 |  |  | Anthropic finding ANT-2026-24EEPSBF, seen on GitHub: https://github.com/tox-dev/python-discovery/pull/207 |
| [GHSA-jpqf-qh96-2pqf](https://github.com/pypa/pipx/security/advisories/GHSA-jpqf-qh96-2pqf) | 2026-11-03 | pip | pipx | 6.7 |  |  | Anthropic finding ANT-2026-WP5C9ZJ4, seen on GitHub: https://github.com/pypa/pipx/pull/2408 |
| [GHSA-m7cj-pw75-p87f](https://github.com/tox-dev/python-discovery/security/advisories/GHSA-m7cj-pw75-p87f) | 2026-11-03 | pip | python-discovery | 4.4 |  |  | Anthropic finding ANT-2026-WXCONOWU, seen on GitHub: https://github.com/tox-dev/python-discovery/pull/209 |
| [CVE-2026-111959](https://www.cve.org/CVERecord?id=CVE-2026-111959) | 2026-11-02 | Apache Software Foundation | Apache Arrow Rust | 9.1 |  |  | Adam Korczynski of Ada Logics \| Anthropic |
| [CVE-2026-109142](https://www.cve.org/CVERecord?id=CVE-2026-109142) | 2026-11-02 | NLnet Labs | Krill | 8.4 |  |  | Anthropic and Ada Logics |
| [CVE-2026-109141](https://www.cve.org/CVERecord?id=CVE-2026-109141) | 2026-11-02 | NLnet Labs | Krill | 8.4 |  |  | Anthropic and Ada Logics |
| [CVE-2026-109140](https://www.cve.org/CVERecord?id=CVE-2026-109140) | 2026-11-02 | NLnet Labs | Krill | 8.4 |  |  | Anthropic and Ada Logics, Aymen Benlamari |
| [GHSA-293p-w6m3-2v9w](https://github.com/tox-dev/tox/security/advisories/GHSA-293p-w6m3-2v9w) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-NACYFCFQ, seen on GitHub: https://github.com/tox-dev/tox/pull/4274 |
| [GHSA-2j7f-mhcv-597g](https://github.com/tox-dev/tox/security/advisories/GHSA-2j7f-mhcv-597g) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-5H60TTGC, seen on GitHub: https://github.com/tox-dev/tox/pull/4297 |
| [GHSA-2qgx-92g9-pq5q](https://github.com/tox-dev/tox/security/advisories/GHSA-2qgx-92g9-pq5q) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-XJHQS1ML, seen on GitHub: https://github.com/tox-dev/tox/pull/4272 |
| [GHSA-5jgm-g6gm-3vmh](https://github.com/tox-dev/tox/security/advisories/GHSA-5jgm-g6gm-3vmh) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-M3GRDGDD, seen on GitHub: https://github.com/tox-dev/tox/pull/4295 |
| [GHSA-7f7x-fhfv-qmxf](https://github.com/tox-dev/tox/security/advisories/GHSA-7f7x-fhfv-qmxf) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-BY55A26Z, seen on GitHub: https://github.com/tox-dev/tox/pull/4284 |
| [GHSA-7w36-9f6w-xwf3](https://github.com/tox-dev/tox/security/advisories/GHSA-7w36-9f6w-xwf3) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-VTD521Y3, seen on GitHub: https://github.com/tox-dev/tox/pull/4268 |
| [GHSA-8fvh-mrv4-2vmc](https://github.com/tox-dev/tox/security/advisories/GHSA-8fvh-mrv4-2vmc) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-1NSRI6NU, seen on GitHub: https://github.com/tox-dev/tox/pull/4289 |
| [GHSA-8qrx-m565-6866](https://github.com/tox-dev/tox/security/advisories/GHSA-8qrx-m565-6866) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-JI840B1P, seen on GitHub: https://github.com/tox-dev/tox/pull/4276 |
| [GHSA-8r7r-3hxx-9362](https://github.com/tox-dev/tox/security/advisories/GHSA-8r7r-3hxx-9362) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-0XX9ARST, seen on GitHub: https://github.com/tox-dev/tox/pull/4283 |
| [GHSA-8v3m-2q48-jqgm](https://github.com/tox-dev/tox/security/advisories/GHSA-8v3m-2q48-jqgm) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-E07E3WEY, seen on GitHub: https://github.com/tox-dev/tox/pull/4290 |
| [GHSA-9729-73pg-qgcw](https://github.com/tox-dev/tox/security/advisories/GHSA-9729-73pg-qgcw) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-BTGRA21M, seen on GitHub: https://github.com/tox-dev/tox/pull/4281 |
| [GHSA-fc4w-j364-mrcg](https://github.com/tox-dev/tox/security/advisories/GHSA-fc4w-j364-mrcg) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-J1B54ZKJ, seen on GitHub: https://github.com/tox-dev/tox/pull/4296 |
| [GHSA-gw7r-p3h7-jw38](https://github.com/tox-dev/tox/security/advisories/GHSA-gw7r-p3h7-jw38) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-GSBFOUOS, seen on GitHub: https://github.com/tox-dev/tox/pull/4288 |
| [GHSA-j5pj-mf94-8h42](https://github.com/tox-dev/tox/security/advisories/GHSA-j5pj-mf94-8h42) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-G9GXXTYN, seen on GitHub: https://github.com/tox-dev/tox/pull/4286 |
| [GHSA-m2m6-2fw4-vpm2](https://github.com/tox-dev/tox/security/advisories/GHSA-m2m6-2fw4-vpm2) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-L86CEC6H, seen on GitHub: https://github.com/tox-dev/tox/pull/4285 |
| [GHSA-mjp6-jfrp-mw63](https://github.com/tox-dev/tox/security/advisories/GHSA-mjp6-jfrp-mw63) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-6VRW72LA, seen on GitHub: https://github.com/tox-dev/tox/pull/4273 |
| [GHSA-mr49-xmjx-fv6w](https://github.com/tox-dev/tox/security/advisories/GHSA-mr49-xmjx-fv6w) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-T286I4M0, seen on GitHub: https://github.com/tox-dev/tox/pull/4277 |
| [GHSA-p46q-v223-x95x](https://github.com/tox-dev/tox/security/advisories/GHSA-p46q-v223-x95x) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-T17665XI, seen on GitHub: https://github.com/tox-dev/tox/pull/4260 |
| [GHSA-pc9c-g49j-w35r](https://github.com/tox-dev/tox/security/advisories/GHSA-pc9c-g49j-w35r) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-3YC8837B, seen on GitHub: https://github.com/tox-dev/tox/pull/4266 |
| [GHSA-q3f3-gxqq-rc76](https://github.com/tox-dev/tox/security/advisories/GHSA-q3f3-gxqq-rc76) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-4SQTH0JG, seen on GitHub: https://github.com/tox-dev/tox/pull/4262 |
| [GHSA-r863-vr4m-5g4r](https://github.com/tox-dev/tox/security/advisories/GHSA-r863-vr4m-5g4r) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-9621TZ2U, seen on GitHub: https://github.com/tox-dev/tox/pull/4265 |
| [GHSA-rhvq-r76m-xmm6](https://github.com/tox-dev/tox/security/advisories/GHSA-rhvq-r76m-xmm6) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-RBHNAX74, seen on GitHub: https://github.com/tox-dev/tox/pull/4280 |
| [GHSA-rm87-mj27-m2q2](https://github.com/tox-dev/tox/security/advisories/GHSA-rm87-mj27-m2q2) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-NQF62HBY, seen on GitHub: https://github.com/tox-dev/tox/pull/4305 |
| [GHSA-rwp2-qcv5-83f8](https://github.com/tox-dev/tox/security/advisories/GHSA-rwp2-qcv5-83f8) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-GWQ8RBX8, seen on GitHub: https://github.com/tox-dev/tox/pull/4294 |
| [GHSA-rxj7-gg7g-p94h](https://github.com/tox-dev/tox/security/advisories/GHSA-rxj7-gg7g-p94h) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-L4LYQNXT, seen on GitHub: https://github.com/tox-dev/tox/pull/4261 |
| [GHSA-x3mf-p8wj-698g](https://github.com/tox-dev/tox/security/advisories/GHSA-x3mf-p8wj-698g) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-8G5VGAL6, seen on GitHub: https://github.com/tox-dev/tox/pull/4292 |
| [GHSA-x4p5-qwgx-4v9x](https://github.com/tox-dev/tox/security/advisories/GHSA-x4p5-qwgx-4v9x) | 2026-10-31 | pip | tox |  |  |  | Anthropic finding ANT-2026-NXLEM0Q7, seen on GitHub: https://github.com/tox-dev/tox/pull/4271 |
| [CVE-2026-119378](https://www.cve.org/CVERecord?id=CVE-2026-119378) | 2026-10-30 | SQLite | SQLite | 6.8 |  |  | Claude and Ada Logics \| Abraxas Labs \| Dan Kennedy |
| [CVE-2026-118782](https://www.cve.org/CVERecord?id=CVE-2026-118782) | 2026-10-29 | npm | node-forge | 7.5 |  |  |  |
| [GHSA-36c6-ghc8-7r85](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-36c6-ghc8-7r85) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-XYJTX7TF, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/782 |
| [GHSA-42xh-2xjj-jxvf](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-42xh-2xjj-jxvf) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-CMROQDYA, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/787 |
| [GHSA-475f-3983-rp27](https://github.com/pypa/pipx/security/advisories/GHSA-475f-3983-rp27) | 2026-10-29 | pip | pipx |  |  |  | Anthropic finding ANT-2026-Y8DNWZ8Q, seen on GitHub: https://github.com/pypa/pipx/pull/2224 |
| [GHSA-48mm-2gch-8864](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-48mm-2gch-8864) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-QXGTF9C3, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/789 |
| [GHSA-635m-p4p2-jj5c](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-635m-p4p2-jj5c) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-S2F9R024, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/784 |
| [GHSA-79wq-5wpg-vm42](https://github.com/pypa/pipx/security/advisories/GHSA-79wq-5wpg-vm42) | 2026-10-29 | pip | pipx |  |  |  | Anthropic finding ANT-2026-GPDEK73X, seen on GitHub: https://github.com/pypa/pipx/pull/2233 |
| [GHSA-85gp-587m-89xq](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-85gp-587m-89xq) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-T790SGWG, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/780 |
| [GHSA-89f5-9wg8-2676](https://github.com/pypa/pipx/security/advisories/GHSA-89f5-9wg8-2676) | 2026-10-29 | pip | pipx |  |  |  | Anthropic finding ANT-2026-0ZHYKR54, seen on GitHub: https://github.com/pypa/pipx/pull/2238 |
| [GHSA-8v28-9xq4-xx33](https://github.com/pypa/pipx/security/advisories/GHSA-8v28-9xq4-xx33) | 2026-10-29 | pip | pipx |  |  |  | Anthropic finding ANT-2026-DTI8TA1Y, seen on GitHub: https://github.com/pypa/pipx/pull/2219 |
| [GHSA-96f5-fc7f-xpw3](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-96f5-fc7f-xpw3) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-E31G6BCE, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/799 |
| [GHSA-c8g9-33jf-43wm](https://github.com/pypa/pipx/security/advisories/GHSA-c8g9-33jf-43wm) | 2026-10-29 | pip | pipx |  |  |  | Anthropic finding ANT-2026-IG9JORII, seen on GitHub: https://github.com/pypa/pipx/pull/2237 |
| [GHSA-ch5w-jq9g-fjw8](https://github.com/pypa/pipx/security/advisories/GHSA-ch5w-jq9g-fjw8) | 2026-10-29 | pip | pipx |  |  |  | Anthropic finding ANT-2026-8HALM8Y0, seen on GitHub: https://github.com/pypa/pipx/pull/2221 |
| [GHSA-ffpw-ffhx-f7pv](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-ffpw-ffhx-f7pv) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-SKASQS3B, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/781 |
| [GHSA-grq3-49f2-55w5](https://github.com/pypa/pipx/security/advisories/GHSA-grq3-49f2-55w5) | 2026-10-29 | pip | pipx |  |  |  | Anthropic finding ANT-2026-FAYJOIBW, seen on GitHub: https://github.com/pypa/pipx/pull/2230 |
| [GHSA-gxq2-3hp6-fwc7](https://github.com/pypa/pipx/security/advisories/GHSA-gxq2-3hp6-fwc7) | 2026-10-29 | pip | pipx |  |  |  | Anthropic finding ANT-2026-W9H31GBR, seen on GitHub: https://github.com/pypa/pipx/pull/2250 |
| [GHSA-h4m9-9cxv-7mwx](https://github.com/pypa/pipx/security/advisories/GHSA-h4m9-9cxv-7mwx) | 2026-10-29 | pip | pipx |  |  |  | Anthropic finding ANT-2026-9SSMEQ2C, seen on GitHub: https://github.com/pypa/pipx/pull/2227 |
| [GHSA-h62m-56w7-cvjw](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-h62m-56w7-cvjw) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-42ODTBQ3, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/783 |
| [GHSA-h7hc-pv3w-c5v6](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-h7hc-pv3w-c5v6) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-S68201JG, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/794 |
| [GHSA-hvcw-wchh-vqc3](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-hvcw-wchh-vqc3) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-J47OJIH8, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/778 |
| [GHSA-j327-mq4m-f8jr](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-j327-mq4m-f8jr) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-WZOUH741, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/777 |
| [GHSA-j3hg-6fjp-45vc](https://github.com/pypa/pipx/security/advisories/GHSA-j3hg-6fjp-45vc) | 2026-10-29 | pip | pipx |  |  |  | Anthropic finding ANT-2026-OAHW5JGL, seen on GitHub: https://github.com/pypa/pipx/pull/2240 |
| [GHSA-j88j-g3p6-jw4w](https://github.com/pypa/pipx/security/advisories/GHSA-j88j-g3p6-jw4w) | 2026-10-29 | pip | pipx |  |  |  | Anthropic finding ANT-2026-2ZQU3TRY, seen on GitHub: https://github.com/pypa/pipx/pull/2245 |
| [GHSA-jrf7-vc84-c846](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-jrf7-vc84-c846) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-HQAXYMSS, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/790 |
| [GHSA-m4mf-ccj8-m7p8](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-m4mf-ccj8-m7p8) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-NKL8GC4H, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/798 |
| [GHSA-mg9x-776j-967v](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-mg9x-776j-967v) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-IXCN29JL, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/785 |
| [GHSA-mhqj-gmj9-328c](https://github.com/pypa/pipx/security/advisories/GHSA-mhqj-gmj9-328c) | 2026-10-29 | pip | pipx |  |  |  | Anthropic finding ANT-2026-5V6ZS3CB, seen on GitHub: https://github.com/pypa/pipx/pull/2242 |
| [GHSA-p7m9-38f5-gq6c](https://github.com/pypa/pipx/security/advisories/GHSA-p7m9-38f5-gq6c) | 2026-10-29 | pip | pipx |  |  |  | Anthropic finding ANT-2026-U13GY6J0, seen on GitHub: https://github.com/pypa/pipx/pull/2246 |
| [GHSA-phmq-p6x5-387q](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-phmq-p6x5-387q) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-XEWEWJUU, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/791 |
| [GHSA-pmc5-p5xg-3jhw](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-pmc5-p5xg-3jhw) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-UCQV6GRY, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/796 |
| [GHSA-px36-2c6r-3664](https://github.com/pypa/pipx/security/advisories/GHSA-px36-2c6r-3664) | 2026-10-29 | pip | pipx |  |  |  | Anthropic finding ANT-2026-KLITYWLG, seen on GitHub: https://github.com/pypa/pipx/pull/2243 |
| [GHSA-qcmv-976v-m7mv](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-qcmv-976v-m7mv) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-P9EAR3B1, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/786 |
| [GHSA-qp84-w85q-7v8q](https://github.com/pypa/pipx/security/advisories/GHSA-qp84-w85q-7v8q) | 2026-10-29 | pip | pipx |  |  |  | Anthropic finding ANT-2026-HNBDZMUW, seen on GitHub: https://github.com/pypa/pipx/pull/2235 |
| [GHSA-qpqv-75wr-3hmw](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-qpqv-75wr-3hmw) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-M46QS0Z9, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/775 |
| [GHSA-r6vj-3j3c-wp28](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-r6vj-3j3c-wp28) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-WMI6WFGR, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/788 |
| [GHSA-rp6q-c7v8-fr6q](https://github.com/pypa/pipx/security/advisories/GHSA-rp6q-c7v8-fr6q) | 2026-10-29 | pip | pipx |  |  |  | Anthropic finding ANT-2026-QKQWS7KD, seen on GitHub: https://github.com/pypa/pipx/pull/2231 |
| [GHSA-v2p2-vqwv-mm6g](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-v2p2-vqwv-mm6g) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-040B4QIJ, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/793 |
| [GHSA-vc94-fwwr-3h3p](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-vc94-fwwr-3h3p) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-TCIYGK7C, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/776 |
| [GHSA-wgv7-rg8w-7xp9](https://github.com/tox-dev/pipdeptree/security/advisories/GHSA-wgv7-rg8w-7xp9) | 2026-10-29 | pip | pipdeptree |  |  |  | Anthropic finding ANT-2026-L4O54KIR, seen on GitHub: https://github.com/tox-dev/pipdeptree/pull/797 |
| [GHSA-xhqr-j9g5-6pq4](https://github.com/pypa/pipx/security/advisories/GHSA-xhqr-j9g5-6pq4) | 2026-10-29 | pip | pipx |  |  |  | Anthropic finding ANT-2026-6WOMZZ1B, seen on GitHub: https://github.com/pypa/pipx/pull/2226 |
| [CVE-2026-112938](https://www.cve.org/CVERecord?id=CVE-2026-112938) | 2026-10-28 | pip | filelock | 5.8 |  |  |  |
| [CVE-2026-112910](https://www.cve.org/CVERecord?id=CVE-2026-112910) | 2026-10-28 | pip | filelock | 5.3 |  |  |  |
| [CVE-2026-112908](https://www.cve.org/CVERecord?id=CVE-2026-112908) | 2026-10-28 | pip | filelock | 5.3 |  |  |  |
| [CVE-2026-112375](https://www.cve.org/CVERecord?id=CVE-2026-112375) | 2026-10-28 | Apache Software Foundation | Apache Kafka | 6.5 |  |  | Arthur Chan <arthur.chan@adalogics.com>, Ada Logics and Anthropic Research \| OpenAI Codex Security - Amy Burnett and Khai Tran \| Mickael Maison <mickael.maison@gmail.com> \| Manikumar Reddy <manikumar.reddy@gmail.com> \| Chia-Ping Tsai <chia7712@gmail.com> |
| [GHSA-2gh9-8m4r-2xwh](https://github.com/tox-dev/platformdirs/security/advisories/GHSA-2gh9-8m4r-2xwh) | 2026-10-28 | pip | platformdirs | 3.3 |  |  | Anthropic finding ANT-2026-Q9YUWBOT, seen on GitHub: https://github.com/tox-dev/platformdirs/pull/669 |
| [GHSA-5pjc-393q-rwmf](https://github.com/tox-dev/platformdirs/security/advisories/GHSA-5pjc-393q-rwmf) | 2026-10-28 | pip | platformdirs | 2.2 |  |  | Anthropic finding ANT-2026-LU7QYVBX, seen on GitHub: https://github.com/tox-dev/platformdirs/pull/662 |
| [GHSA-9w45-w2cj-r5hx](https://github.com/tox-dev/platformdirs/security/advisories/GHSA-9w45-w2cj-r5hx) | 2026-10-28 | pip | platformdirs | 3.3 |  |  | Anthropic finding ANT-2026-NXIVZ0HL, seen on GitHub: https://github.com/tox-dev/platformdirs/pull/665 |
| [GHSA-jmm4-8x35-q6fq](https://github.com/tox-dev/platformdirs/security/advisories/GHSA-jmm4-8x35-q6fq) | 2026-10-28 | pip | platformdirs | 3.3 |  |  | Anthropic finding ANT-2026-UJJM5OMU, seen on GitHub: https://github.com/tox-dev/platformdirs/pull/668 |
| [GHSA-mmf6-974m-4f43](https://github.com/tox-dev/platformdirs/security/advisories/GHSA-mmf6-974m-4f43) | 2026-10-28 | pip | platformdirs | 3.3 |  |  | Anthropic finding ANT-2026-PUDJWK96, seen on GitHub: https://github.com/tox-dev/platformdirs/pull/667 |
| [GHSA-rjcv-6975-fwqp](https://github.com/tox-dev/platformdirs/security/advisories/GHSA-rjcv-6975-fwqp) | 2026-10-28 | pip | platformdirs | 2.5 |  |  | Anthropic finding ANT-2026-L3YYHYGD, seen on GitHub: https://github.com/tox-dev/platformdirs/pull/670 |
| [CVE-2026-77172](https://www.cve.org/CVERecord?id=CVE-2026-77172) | 2026-10-27 | Nextcloud | Server | 5.3 |  |  | Nicholas Carlini (npc) |
| [CVE-2026-57191](https://www.cve.org/CVERecord?id=CVE-2026-57191) | Reserved | asterisk | asterisk |  | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-HFGGE6HR) |  | Anthropic |
| [CVE-2026-115933](https://www.cve.org/CVERecord?id=CVE-2026-115933) | 2026-10-24 | GitroomHQ | postiz-app | 9.9 |  |  | Anthropic, PBC \| Enno Gelhaus \| Nevo David |
| [CVE-2026-115932](https://www.cve.org/CVERecord?id=CVE-2026-115932) | 2026-10-24 | GitroomHQ | postiz-app | 9.6 |  |  | Anthropic, PBC \| Enno Gelhaus \| Nevo David |
| [CVE-2026-115931](https://www.cve.org/CVERecord?id=CVE-2026-115931) | 2026-10-23 | GitroomHQ | postiz-app | 9.9 |  |  | Anthropic, PBC \| Enno Gelhaus \| Nevo David |
| [CVE-2026-112913](https://www.cve.org/CVERecord?id=CVE-2026-112913) | 2026-10-23 | pip | filelock | 3.3 |  |  |  |
| [CVE-2026-97631](https://www.cve.org/CVERecord?id=CVE-2026-97631) | 2026-10-22 | TianoCore | EDK2 | 9.5 |  |  | Alex Matrosov (Anthropic) \| Dan Holmes-Mitra (Google) |
| [CVE-2026-112902](https://www.cve.org/CVERecord?id=CVE-2026-112902) | 2026-10-21 | pip | Pillow | 8.3 |  |  | @carlini (reporter) |
| [CVE-2026-96778](https://www.cve.org/CVERecord?id=CVE-2026-96778) | 2026-10-21 | pip | Pillow | 7.7 |  |  | @carlini (reporter) |
| [CVE-2026-113725](https://www.cve.org/CVERecord?id=CVE-2026-113725) | 2026-10-20 | pip | virtualenv | 7.8 |  |  | @gaborbernat (remediation_developer) |
| [CVE-2026-113724](https://www.cve.org/CVERecord?id=CVE-2026-113724) | 2026-10-20 | pip | virtualenv | 4.5 |  |  |  |
| [CVE-2026-113723](https://www.cve.org/CVERecord?id=CVE-2026-113723) | 2026-10-20 | pip | virtualenv | 7.1 |  |  |  |
| [CVE-2026-113722](https://www.cve.org/CVERecord?id=CVE-2026-113722) | 2026-10-20 | pip | virtualenv | 7.8 |  |  |  |
| [CVE-2026-113721](https://www.cve.org/CVERecord?id=CVE-2026-113721) | 2026-10-20 | pip | virtualenv | 4.5 |  |  |  |
| [CVE-2026-113720](https://www.cve.org/CVERecord?id=CVE-2026-113720) | 2026-10-20 | pip | virtualenv | 4.4 |  |  |  |
| [CVE-2026-113719](https://www.cve.org/CVERecord?id=CVE-2026-113719) | 2026-10-20 | pip | virtualenv | 4.5 |  |  |  |
| [CVE-2026-113718](https://www.cve.org/CVERecord?id=CVE-2026-113718) | 2026-10-20 | pip | virtualenv | 7.1 |  |  |  |
| [CVE-2026-113717](https://www.cve.org/CVERecord?id=CVE-2026-113717) | 2026-10-20 | pip | virtualenv | 2.3 |  |  |  |
| [CVE-2026-113716](https://www.cve.org/CVERecord?id=CVE-2026-113716) | 2026-10-20 | pip | virtualenv | 4.5 |  |  |  |
| [CVE-2026-113715](https://www.cve.org/CVERecord?id=CVE-2026-113715) | 2026-10-20 | pip | virtualenv | 2.0 |  |  |  |
| [CVE-2026-113714](https://www.cve.org/CVERecord?id=CVE-2026-113714) | 2026-10-20 | pip | virtualenv | 2.3 |  |  |  |
| [CVE-2026-113713](https://www.cve.org/CVERecord?id=CVE-2026-113713) | 2026-10-20 | pip | virtualenv | 4.4 |  |  |  |
| [CVE-2026-112941](https://www.cve.org/CVERecord?id=CVE-2026-112941) | 2026-10-20 | pip | filelock | 3.3 |  |  |  |
| [CVE-2026-112940](https://www.cve.org/CVERecord?id=CVE-2026-112940) | 2026-10-20 | pip | filelock | 7.1 |  |  |  |
| [CVE-2026-112939](https://www.cve.org/CVERecord?id=CVE-2026-112939) | 2026-10-20 | pip | filelock | 4.7 |  |  |  |
| [CVE-2026-112937](https://www.cve.org/CVERecord?id=CVE-2026-112937) | 2026-10-20 | pip | filelock | 6.1 |  |  |  |
| [CVE-2026-112935](https://www.cve.org/CVERecord?id=CVE-2026-112935) | 2026-10-20 | pip | filelock | 4.7 |  |  |  |
| [CVE-2026-112934](https://www.cve.org/CVERecord?id=CVE-2026-112934) | 2026-10-20 | pip | filelock | 6.1 |  |  |  |
| [CVE-2026-112915](https://www.cve.org/CVERecord?id=CVE-2026-112915) | 2026-10-20 | pip | filelock | 5.5 |  |  |  |
| [CVE-2026-112914](https://www.cve.org/CVERecord?id=CVE-2026-112914) | 2026-10-20 | pip | filelock | 5.3 |  |  |  |
| [CVE-2026-112912](https://www.cve.org/CVERecord?id=CVE-2026-112912) | 2026-10-20 | pip | filelock | 2.5 |  |  |  |
| [CVE-2026-112911](https://www.cve.org/CVERecord?id=CVE-2026-112911) | 2026-10-20 | pip | filelock | 6.3 |  |  |  |
| [CVE-2026-112909](https://www.cve.org/CVERecord?id=CVE-2026-112909) | 2026-10-20 | pip | filelock | 6.1 |  |  |  |
| [CVE-2026-112906](https://www.cve.org/CVERecord?id=CVE-2026-112906) | 2026-10-20 | pip | filelock | 4.7 |  |  |  |
| [CVE-2026-107928](https://www.cve.org/CVERecord?id=CVE-2026-107928) | 2026-10-20 | curl | curl | 8.1 |  |  | Luna with Claude \| Anthropic \| Stefan Eissing |
| [CVE-2026-112897](https://www.cve.org/CVERecord?id=CVE-2026-112897) | 2026-10-19 | pip | Pillow | 8.7 |  |  | @carlini (reporter) |
| [CVE-2026-112404](https://www.cve.org/CVERecord?id=CVE-2026-112404) | 2026-10-19 | pip | Pillow | 8.8 |  |  | @carlini (reporter) \| @Kadd01 (reporter) \| @bryans3c (reporter) |
| [CVE-2026-112403](https://www.cve.org/CVERecord?id=CVE-2026-112403) | 2026-10-19 | pip | Pillow | 9.2 |  |  | @DavidKorczynski (reporter) |
| [CVE-2026-112395](https://www.cve.org/CVERecord?id=CVE-2026-112395) | 2026-10-19 | pip | pillow | 6.5 |  |  | @DavidKorczynski (reporter) \| @radarhere (remediation_developer) \| @hugovk (remediation_reviewer) |
| [CVE-2026-112393](https://www.cve.org/CVERecord?id=CVE-2026-112393) | 2026-10-19 | pip | Pillow | 9.2 |  |  | @carlini (reporter) \| @Tomer-PL (reporter) |
| [CVE-2026-98628](https://www.cve.org/CVERecord?id=CVE-2026-98628) | 2026-10-18 | Linux | Linux |  |  |  | Reported-by: Nicholas Carlini <npc@anthropic.com> \| Suggested-by: Nicholas Carlini <npc@anthropic.com> |
| [CVE-2026-98627](https://www.cve.org/CVERecord?id=CVE-2026-98627) | 2026-10-18 | Linux | Linux |  |  |  | Reported-by: Nicholas Carlini <npc@anthropic.com> \| Suggested-by: Nicholas Carlini <npc@anthropic.com> |
| [CVE-2026-98626](https://www.cve.org/CVERecord?id=CVE-2026-98626) | 2026-10-18 | Linux | Linux |  |  |  | Reported-by: Nicholas Carlini <npc@anthropic.com> \| Suggested-by: Nicholas Carlini <npc@anthropic.com> |
| [CVE-2026-98613](https://www.cve.org/CVERecord?id=CVE-2026-98613) | 2026-10-18 | Linux | Linux |  |  |  | Reported-by: Nicholas Carlini <npc@anthropic.com> \| Suggested-by: Nicholas Carlini <npc@anthropic.com> |
| [CVE-2026-98591](https://www.cve.org/CVERecord?id=CVE-2026-98591) | 2026-10-18 | Linux | Linux |  |  |  | Reported-by: Nicholas Carlini <nicholas@carlini.com> |
| [CVE-2026-98590](https://www.cve.org/CVERecord?id=CVE-2026-98590) | 2026-10-18 | Linux | Linux |  |  |  | Reported-by: Nicholas Carlini <nicholas@carlini.com> \| Suggested-by: Nicholas Carlini <nicholas@carlini.com> |
| [CVE-2026-98589](https://www.cve.org/CVERecord?id=CVE-2026-98589) | 2026-10-18 | Linux | Linux |  |  |  | Reported-by: Nicholas Carlini <nicholas@carlini.com> \| Suggested-by: Nicholas Carlini <nicholas@carlini.com> |
| [CVE-2026-109588](https://www.cve.org/CVERecord?id=CVE-2026-109588) | 2026-10-16 | FreeRTOS | FreeRTOS-Kernel | 8.8 |  |  | Ada Logics Ltd \| Anthropic |
| [CVE-2026-109587](https://www.cve.org/CVERecord?id=CVE-2026-109587) | 2026-10-16 | FreeRTOS | FreeRTOS-Kernel | 8.8 |  |  | Ada Logics Ltd \| Anthropic |
| [CVE-2026-18799](https://www.cve.org/CVERecord?id=CVE-2026-18799) | 2026-10-16 | Mattermost | Mattermost | 4.3 |  |  | Claude and Ada Logics |
| [CVE-2026-98432](https://www.cve.org/CVERecord?id=CVE-2026-98432) | 2026-10-15 | Linux | Linux | 9.8 |  | ✅ | Reported-by: Xinyang Ge <xinyang@anthropic.com> |
| [CVE-2026-97629](https://www.cve.org/CVERecord?id=CVE-2026-97629) | 2026-10-14 | F5 | NGINX Plus | 6.5 |  |  | F5 acknowledges PhiNode Labs, Gyejin Lee (QED Audit), Liviu-Alexandru Bud & Marc Luchian, Anthropic & Ada Logics, and Vivek Parikh of Zero-Day Research Labs for bringing this issue to our attention and following the highest standards of coordinated disclosure. |
| [CVE-2026-92392](https://www.cve.org/CVERecord?id=CVE-2026-92392) | 2026-10-14 | curl | curl | 8.1 |  |  | Luna with Claude \| Anthropic \| Stefan Eissing |
| [CVE-2026-86856](https://www.cve.org/CVERecord?id=CVE-2026-86856) | 2026-10-14 | Red Hat | Fast Datapath for RHEL 10 | 6.5 |  |  | Red Hat would like to thank Anthropic Research for reporting this issue. |
| [CVE-2026-86847](https://www.cve.org/CVERecord?id=CVE-2026-86847) | 2026-10-14 | Red Hat | Fast Datapath for RHEL 10 | 6.5 |  |  | Red Hat would like to thank Anthropic Research for reporting this issue. |
| [CVE-2026-86846](https://www.cve.org/CVERecord?id=CVE-2026-86846) | 2026-10-14 | Red Hat | Fast Datapath for RHEL 10 | 6.5 |  |  | Red Hat would like to thank Anthropic Research for reporting this issue. |
| [CVE-2026-86845](https://www.cve.org/CVERecord?id=CVE-2026-86845) | 2026-10-14 | Red Hat | Fast Datapath for RHEL 10 | 6.5 |  |  | Red Hat would like to thank Anthropic Research for reporting this issue. |
| [CVE-2026-86566](https://www.cve.org/CVERecord?id=CVE-2026-86566) | 2026-10-14 | Red Hat | Fast Datapath for RHEL 10 | 6.5 |  |  | Red Hat would like to thank Anthropic Research and Arthur Chan (Ada Logics) for reporting this issue. |
| [CVE-2026-86563](https://www.cve.org/CVERecord?id=CVE-2026-86563) | 2026-10-14 | Red Hat | Fast Datapath for RHEL 10 | 7.8 |  |  | Red Hat would like to thank Anthropic Research for reporting this issue. |
| [CVE-2026-86562](https://www.cve.org/CVERecord?id=CVE-2026-86562) | 2026-10-14 | Red Hat | Fast Datapath for RHEL 10 | 7.8 |  |  | Red Hat would like to thank Anthropic Research and Arthur Chan (Ada Logics) for reporting this issue. |
| [CVE-2026-86561](https://www.cve.org/CVERecord?id=CVE-2026-86561) | 2026-10-14 | Red Hat | Fast Datapath for RHEL 10 | 6.5 |  |  | Red Hat would like to thank Anthropic Research for reporting this issue. |
| [CVE-2026-94603](https://www.cve.org/CVERecord?id=CVE-2026-94603) | 2026-10-13 | go.podman.io | podman/v6 | 10.0 |  |  | @nazeeh111 (analyst) \| @zuhairhalawa (analyst) |
| [CVE-2026-77207](https://www.cve.org/CVERecord?id=CVE-2026-77207) | 2026-10-13 | The Libreswan Project | libreswan | 7.5 |  |  | Claude (Anthropic) \| David Korczynski (ADA Logics Ltd) |
| [CVE-2026-77206](https://www.cve.org/CVERecord?id=CVE-2026-77206) | 2026-10-13 | The Libreswan Project | libreswan | 7.5 |  |  | Claude (Anthropic) \| David Korczynski (ADA Logics Ltd) |
| [CVE-2026-108094](https://www.cve.org/CVERecord?id=CVE-2026-108094) | 2026-10-12 | Red Hat | Red Hat Enterprise Linux 10 | 7.8 |  |  | Red Hat would like to thank Calif.io (security-disclosures@calif.io), in collaboration with Anthropic for reporting this issue. |
| [CVE-2026-103658](https://www.cve.org/CVERecord?id=CVE-2026-103658) | 2026-10-12 | GNU | Aspell | 5.9 |  |  | Anthropic, Claude \| Ada Logics |
| [CVE-2026-107570](https://www.cve.org/CVERecord?id=CVE-2026-107570) | 2026-10-08 | mutt | mutt | 2.5 |  |  | Calif.io, in collaboration with Anthropic |
| [CVE-2026-103604](https://www.cve.org/CVERecord?id=CVE-2026-103604) | 2026-10-02 | Legion of the Bouncy Castle Inc. | bc-csharp | 8.7 |  |  | Discovered by Claude, Anthropic's AI assistant, and triaged by the Anthropic security team in collaboration with Anthropic Research. |
| [CVE-2026-103603](https://www.cve.org/CVERecord?id=CVE-2026-103603) | 2026-10-02 | Legion of the Bouncy Castle Inc. | bc-csharp | 8.7 |  |  | Discovered by Claude, Anthropic's AI assistant, and triaged by the Anthropic security team in collaboration with Anthropic Research. |
| [CVE-2026-103602](https://www.cve.org/CVERecord?id=CVE-2026-103602) | 2026-10-02 | Legion of the Bouncy Castle Inc. | bc-csharp | 8.2 |  |  | Discovered by Claude, Anthropic's AI assistant, and triaged by the Anthropic security team in collaboration with Anthropic Research. |
| [CVE-2026-103601](https://www.cve.org/CVERecord?id=CVE-2026-103601) | 2026-10-02 | Legion of the Bouncy Castle Inc. | bc-csharp | 8.2 |  |  | Discovered by Claude, Anthropic's AI assistant, and triaged by the Anthropic security team in collaboration with Anthropic Research. |
| [CVE-2026-66858](https://www.cve.org/CVERecord?id=CVE-2026-66858) | 2026-10-02 | Apache Software Foundation | Apache Thrift | 8.7 |  |  | Claude (Anthropic Research) \| Arthur Chan, Ada Logics \| Apache Thrift Developers |
| [CVE-2026-66837](https://www.cve.org/CVERecord?id=CVE-2026-66837) | 2026-10-02 | Apache Software Foundation | Apache Thrift | 8.7 |  |  | Claude (Anthropic Research) \| Arthur Chan, Ada Logics (arthur.chan@adalogics.com) |
| [CVE-2026-66081](https://www.cve.org/CVERecord?id=CVE-2026-66081) | 2026-10-02 | Apache Software Foundation | Apache Thrift | 8.7 |  |  | Akhil Koul \| Claude (Anthropic Research) \| Arthur Chan, Ada Logics (arthur.chan@adalogics.com) |
| [CVE-2026-63772](https://www.cve.org/CVERecord?id=CVE-2026-63772) | 2026-10-02 | Apache Software Foundation | Apache Thrift | 8.7 |  |  | Anthropic (agentic research) + Ada Logics; reported by Adam Korczynski |
| [CVE-2026-63578](https://www.cve.org/CVERecord?id=CVE-2026-63578) | 2026-10-02 | Legion of the Bouncy Castle Inc. | bc-csharp | 7.1 |  |  | Discovered by Claude, Anthropic's AI assistant, and triaged by the Anthropic security team in collaboration with Anthropic Research. |
| [CVE-2026-63577](https://www.cve.org/CVERecord?id=CVE-2026-63577) | 2026-10-02 | Legion of the Bouncy Castle Inc. | bc-csharp | 8.2 |  |  | Discovered by Claude, Anthropic's AI assistant, and triaged by the Anthropic security team in collaboration with Anthropic Research. |
| [CVE-2026-63576](https://www.cve.org/CVERecord?id=CVE-2026-63576) | 2026-10-02 | Legion of the Bouncy Castle Inc. | bc-csharp | 8.2 |  |  | Discovered by Claude, Anthropic's AI assistant, and triaged by the Anthropic security team in collaboration with Anthropic Research. |
| [CVE-2026-63574](https://www.cve.org/CVERecord?id=CVE-2026-63574) | 2026-10-02 | Legion of the Bouncy Castle Inc. | bc-csharp | 8.7 |  |  | Discovered by Claude, Anthropic's AI assistant, and triaged by the Anthropic security team in collaboration with Anthropic Research. |
| [CVE-2026-63573](https://www.cve.org/CVERecord?id=CVE-2026-63573) | 2026-10-02 | Legion of the Bouncy Castle Inc. | bc-csharp | 8.2 |  |  | Discovered by Claude, Anthropic's AI assistant, and triaged by the Anthropic security team in collaboration with Anthropic Research. |
| [CVE-2026-63571](https://www.cve.org/CVERecord?id=CVE-2026-63571) | 2026-10-02 | Legion of the Bouncy Castle Inc. | bc-csharp | 8.7 |  |  | Discovered by Claude, Anthropic's AI assistant, and triaged by the Anthropic security team in collaboration with Anthropic Research. |
| [CVE-2026-63570](https://www.cve.org/CVERecord?id=CVE-2026-63570) | 2026-10-02 | Legion of the Bouncy Castle Inc. | bc-csharp | 7.1 |  |  | Discovered by Claude, Anthropic's AI assistant, and triaged by the Anthropic security team in collaboration with Anthropic Research. |
| [CVE-2026-63569](https://www.cve.org/CVERecord?id=CVE-2026-63569) | 2026-10-02 | Legion of the Bouncy Castle Inc. | bc-csharp | 9.1 |  |  | Discovered by Claude, Anthropic's AI assistant, and triaged by the Anthropic security team in collaboration with Anthropic Research. |
| [CVE-2026-63568](https://www.cve.org/CVERecord?id=CVE-2026-63568) | 2026-10-02 | Legion of the Bouncy Castle Inc. | bc-csharp | 8.7 |  |  | Discovered by Claude, Anthropic's AI assistant, and triaged by the Anthropic security team in collaboration with Anthropic Research. |
| [CVE-2026-63567](https://www.cve.org/CVERecord?id=CVE-2026-63567) | 2026-10-02 | Legion of the Bouncy Castle Inc. | bc-csharp | 8.2 |  |  | Discovered by Claude, Anthropic's AI assistant, and triaged by the Anthropic security team in collaboration with Anthropic Research. |
| [CVE-2026-63566](https://www.cve.org/CVERecord?id=CVE-2026-63566) | 2026-10-02 | Legion of the Bouncy Castle Inc. | bc-csharp | 8.7 |  |  | Discovered by Claude, Anthropic's AI assistant, and triaged by the Anthropic security team in collaboration with Anthropic Research. |
| [CVE-2026-61373](https://www.cve.org/CVERecord?id=CVE-2026-61373) | 2026-10-02 | Apache Software Foundation | Apache Thrift | 8.7 |  |  | Claude (Anthropic Research) \| Arthur Chan, Ada Logics (arthur.chan@adalogics.com) \| n0mi1k |
| [CVE-2026-17508](https://www.cve.org/CVERecord?id=CVE-2026-17508) | 2026-10-02 | Legion of the Bouncy Castle Inc. | BC-JAVA | 5.3 |  |  | Mirko Swillus on behalf of Alpha-Omega (alpha-omega.dev), using Scrutineer with an Anthropic Claude model provided through Project Glasswing \| Yu Bao from the PayPal Cyber Security Team |
| [CVE-2026-17507](https://www.cve.org/CVERecord?id=CVE-2026-17507) | 2026-10-02 | Legion of the Bouncy Castle Inc. | BC-JAVA | 8.7 |  |  | Mirko Swillus on behalf of Alpha-Omega (alpha-omega.dev), using Scrutineer with an Anthropic Claude model provided through Project Glasswing |
| [CVE-2026-16001](https://www.cve.org/CVERecord?id=CVE-2026-16001) | 2026-10-02 | Legion of the Bouncy Castle Inc. | bc-csharp | 8.2 |  |  | Discovered by Claude, Anthropic's AI assistant, and triaged by the Anthropic security team in collaboration with Anthropic Research. |
| [CVE-2026-16000](https://www.cve.org/CVERecord?id=CVE-2026-16000) | 2026-10-02 | Legion of the Bouncy Castle Inc. | bc-csharp | 8.7 |  |  | Discovered by Claude, Anthropic's AI assistant, and triaged by the Anthropic security team in collaboration with Anthropic Research. |
| [CVE-2026-15999](https://www.cve.org/CVERecord?id=CVE-2026-15999) | 2026-10-02 | Legion of the Bouncy Castle Inc. | bc-csharp | 8.2 |  |  | Discovered by Claude, Anthropic's AI assistant, and triaged by the Anthropic security team in collaboration with Anthropic Research. |
| [CVE-2026-93546](https://www.cve.org/CVERecord?id=CVE-2026-93546) | 2026-10-01 | Apache Software Foundation | Apache HTTP Server | 8.8 |  |  | Zhen Kong \| Calif.io in collaboration with Anthropic \| AISLE in partnership with Red Hat |
| [CVE-2026-101283](https://www.cve.org/CVERecord?id=CVE-2026-101283) | 2026-09-30 | esnet | iperf3 | 9.2 |  |  | Anthropic \| Ada Logics |
| [CVE-2026-101276](https://www.cve.org/CVERecord?id=CVE-2026-101276) | 2026-09-30 | esnet | iperf3 | 9.2 |  |  | Anthropic \| Ada Logics |
| [CVE-2026-96423](https://www.cve.org/CVERecord?id=CVE-2026-96423) | 2026-09-29 | Wireshark Foundation | Wireshark | 5.5 |  |  | Claude and Ada Logics |
| [CVE-2026-96421](https://www.cve.org/CVERecord?id=CVE-2026-96421) | 2026-09-29 | Wireshark Foundation | Wireshark | 5.5 |  |  | Claude and Ada Logics |
| [CVE-2026-96418](https://www.cve.org/CVERecord?id=CVE-2026-96418) | 2026-09-29 | Wireshark Foundation | Wireshark | 5.5 |  |  | Credit: Claude and Ada Logics |
| [CVE-2026-96416](https://www.cve.org/CVERecord?id=CVE-2026-96416) | 2026-09-29 | Wireshark Foundation | Wireshark | 5.5 |  |  | Claude and Ada Logics |
| [CVE-2026-92222](https://www.cve.org/CVERecord?id=CVE-2026-92222) | 2026-09-29 | Joomla! Project | Joomla! CMS | 8.9 |  |  | Aria Akhavan \| Calif.io in collaboration with Anthropic |
| [CVE-2026-90915](https://www.cve.org/CVERecord?id=CVE-2026-90915) | 2026-09-29 | Joomla! Project | Joomla! CMS | 7.0 |  |  | Aria Akhavan \| Calif.io in collaboration with Anthropic |
| [CVE-2026-94419](https://www.cve.org/CVERecord?id=CVE-2026-94419) | 2026-09-27 | wolfSSL | wolfSSL | 2.3 |  |  | Anthropic OSS program |
| [CVE-2026-94418](https://www.cve.org/CVERecord?id=CVE-2026-94418) | 2026-09-27 | wolfSSL | wolfSSL | 2.3 |  |  | Anthropic OSS program |
| [CVE-2026-94417](https://www.cve.org/CVERecord?id=CVE-2026-94417) | 2026-09-27 | wolfSSL | wolfSSL | 2.3 |  |  | Anthropic OSS program |
| [CVE-2026-93304](https://www.cve.org/CVERecord?id=CVE-2026-93304) | 2026-09-27 | wolfSSL | wolfSSL | 6.3 |  |  | Anthropic OSS program |
| [CVE-2026-93302](https://www.cve.org/CVERecord?id=CVE-2026-93302) | 2026-09-27 | wolfSSL | wolfSSL | 8.3 |  |  | Anthropic OSS program |
| [CVE-2026-98134](https://www.cve.org/CVERecord?id=CVE-2026-98134) | 2026-09-25 | Linux | Linux | 5.5 |  |  |  |
| [CVE-2026-98085](https://www.cve.org/CVERecord?id=CVE-2026-98085) | 2026-09-25 | Linux | Linux | 5.5 |  |  |  |
| [CVE-2026-98075](https://www.cve.org/CVERecord?id=CVE-2026-98075) | 2026-09-25 | Linux | Linux | 5.5 |  |  | Reported-by: Nicholas Carlini <npc@anthropic.com> \| Suggested-by: Nicholas Carlini <npc@anthropic.com> |
| [CVE-2026-98062](https://www.cve.org/CVERecord?id=CVE-2026-98062) | 2026-09-25 | Linux | Linux | 5.5 |  |  | Reported-by: Nicholas Carlini <npc@anthropic.com> \| Suggested-by: Nicholas Carlini <npc@anthropic.com> |
| [CVE-2026-98061](https://www.cve.org/CVERecord?id=CVE-2026-98061) | 2026-09-25 | Linux | Linux | 5.5 |  |  | Reported-by: Nicholas Carlini <npc@anthropic.com> \| Suggested-by: Nicholas Carlini <npc@anthropic.com> |
| [CVE-2026-98060](https://www.cve.org/CVERecord?id=CVE-2026-98060) | 2026-09-25 | Linux | Linux | 7.8 |  |  | Reported-by: Nicholas Carlini <npc@anthropic.com> \| Suggested-by: Nicholas Carlini <npc@anthropic.com> |
| [CVE-2026-98059](https://www.cve.org/CVERecord?id=CVE-2026-98059) | 2026-09-25 | Linux | Linux | 5.5 |  |  | Reported-by: Nicholas Carlini <npc@anthropic.com> \| Suggested-by: Nicholas Carlini <npc@anthropic.com> |
| [CVE-2026-98058](https://www.cve.org/CVERecord?id=CVE-2026-98058) | 2026-09-25 | Linux | Linux | 5.5 |  |  | Reported-by: Nicholas Carlini <npc@anthropic.com> \| Suggested-by: Nicholas Carlini <npc@anthropic.com> |
| [CVE-2026-98049](https://www.cve.org/CVERecord?id=CVE-2026-98049) | 2026-09-25 | Linux | Linux | 5.5 |  |  | Reported-by: Nicholas Carlini <npc@anthropic.com> \| Suggested-by: Nicholas Carlini <npc@anthropic.com> |
| [CVE-2026-98047](https://www.cve.org/CVERecord?id=CVE-2026-98047) | 2026-09-25 | Linux | Linux |  |  |  | Reported-by: Nicholas Carlini <npc@anthropic.com> \| Suggested-by: Nicholas Carlini <npc@anthropic.com> |
| [CVE-2026-98040](https://www.cve.org/CVERecord?id=CVE-2026-98040) | 2026-09-25 | Linux | Linux |  |  |  | Reported-by: Nicholas Carlini <npc@anthropic.com> \| Suggested-by: Nicholas Carlini <npc@anthropic.com> |
| [CVE-2026-98039](https://www.cve.org/CVERecord?id=CVE-2026-98039) | 2026-09-25 | Linux | Linux |  |  |  | Reported-by: Nicholas Carlini <npc@anthropic.com> \| Suggested-by: Nicholas Carlini <npc@anthropic.com> |
| [CVE-2026-98038](https://www.cve.org/CVERecord?id=CVE-2026-98038) | 2026-09-25 | Linux | Linux |  |  |  | Reported-by: Nicholas Carlini <npc@anthropic.com> \| Suggested-by: Nicholas Carlini <npc@anthropic.com> |
| [CVE-2026-98037](https://www.cve.org/CVERecord?id=CVE-2026-98037) | 2026-09-25 | Linux | Linux |  |  |  | Reported-by: Nicholas Carlini <npc@anthropic.com> \| Suggested-by: Nicholas Carlini <npc@anthropic.com> |
| [CVE-2026-98036](https://www.cve.org/CVERecord?id=CVE-2026-98036) | 2026-09-25 | Linux | Linux |  |  |  | Reported-by: Nicholas Carlini <npc@anthropic.com> \| Suggested-by: Nicholas Carlini <npc@anthropic.com> |
| [CVE-2026-98034](https://www.cve.org/CVERecord?id=CVE-2026-98034) | 2026-09-25 | Linux | Linux |  |  |  | Reported-by: Nicholas Carlini <npc@anthropic.com> \| Suggested-by: Nicholas Carlini <npc@anthropic.com> |
| [CVE-2026-98033](https://www.cve.org/CVERecord?id=CVE-2026-98033) | 2026-09-25 | Linux | Linux |  |  |  | Reported-by: Nicholas Carlini <npc@anthropic.com> \| Suggested-by: Nicholas Carlini <npc@anthropic.com> |
| [CVE-2026-97524](https://www.cve.org/CVERecord?id=CVE-2026-97524) | 2026-09-25 | Linux | Linux | 7.5 |  |  | Reported-by: Xinyang Ge <xinyang@anthropic.com> |
| [CVE-2026-97523](https://www.cve.org/CVERecord?id=CVE-2026-97523) | 2026-09-25 | Linux | Linux | 7.5 |  |  | Reported-by: Xinyang Ge <xinyang@anthropic.com> |
| [CVE-2026-96812](https://www.cve.org/CVERecord?id=CVE-2026-96812) | 2026-09-25 | Google | gVisor | 8.8 |  |  | Anthropic (using Claude) |
| [CVE-2026-89422](https://www.cve.org/CVERecord?id=CVE-2026-89422) | 2026-09-22 | Erlang | OTP | 9.3 |  |  | Milad Nasr / Anthropic \| Luna Tong / Anthropic \| Ingela Andin |
| [CVE-2026-63276](https://www.cve.org/CVERecord?id=CVE-2026-63276) | 2026-09-22 | The Document Foundation | LibreOffice | 5.4 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-YA6ADR86) |  | Claude, found by Anthropic using agents to study the security of open-source projects \| Ada Logics, validating and reporting \| Caolán McNamara of Collabora Productivity |
| [CVE-2026-63275](https://www.cve.org/CVERecord?id=CVE-2026-63275) | 2026-09-22 | The Document Foundation | LibreOffice | 5.4 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-RNHRV8B9) |  | Claude, found by Anthropic using agents to study the security of open-source projects \| Ada Logics, validating and reporting \| Caolán McNamara of Collabora Productivity |
| [CVE-2026-63274](https://www.cve.org/CVERecord?id=CVE-2026-63274) | 2026-09-22 | The Document Foundation | LibreOffice | 5.4 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-QT406EDT) |  | Claude, found by Anthropic using agents to study the security of open-source projects \| Ada Logics, validating and reporting \| Caolán McNamara of Collabora Productivity |
| [CVE-2026-63273](https://www.cve.org/CVERecord?id=CVE-2026-63273) | 2026-09-22 | The Document Foundation | LibreOffice | 5.4 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-J00S1S9Y) |  | Claude, found by Anthropic using agents to study the security of open-source projects \| Ada Logics, validating and reporting \| Caolán McNamara of Collabora Productivity |
| [CVE-2026-63272](https://www.cve.org/CVERecord?id=CVE-2026-63272) | 2026-09-22 | The Document Foundation | LibreOffice | 5.4 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-CRFDC4JM) |  | Claude, found by Anthropic using agents to study the security of open-source projects \| Ada Logics, validating and reporting \| Caolán McNamara of Collabora Productivity |
| [CVE-2026-93292](https://www.cve.org/CVERecord?id=CVE-2026-93292) | 2026-09-17 | SigNoz | signoz | 8.4 |  |  | 4NK1T \| axel-corsiez \| morimori-dev \| newugly \| thaidn (Calif.io, in collaboration with Anthropic) \| hackchang \| Scott Moore - VulnCheck |
| [CVE-2026-44236](https://www.cve.org/CVERecord?id=CVE-2026-44236) | 2026-09-17 | alanxz | rabbitmq-c | 7.1 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-D7FC4YDQ) |  | Anthropic |
| [CVE-2026-44235](https://www.cve.org/CVERecord?id=CVE-2026-44235) | 2026-09-17 | alanxz | rabbitmq-c | 6.5 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-GTGXBRXN) |  | Anthropic |
| [CVE-2026-92729](https://www.cve.org/CVERecord?id=CVE-2026-92729) | 2026-09-16 | SigNoz | signoz | 8.8 |  |  | 4NK1T \| lighthousekeeper1212 \| 0xVijay \| axel-corsiez \| morimori-dev \| PLpaPLpa \| newugly \| thaidn (Calif.io, in collaboration with Anthropic) \| hackchang \| Wenhao Wu (d3do-23), Southeast University |
| [CVE-2026-91104](https://www.cve.org/CVERecord?id=CVE-2026-91104) | 2026-09-16 | HP Inc. | HP Linux Imaging and Printing Software (HPLIP) | 9.3 |  |  | Calif.io in collaboration with Anthropic |
| [CVE-2026-82717](https://www.cve.org/CVERecord?id=CVE-2026-82717) | 2026-09-16 | NLnet Labs | Unbound | 8.4 |  |  | Ben Morris (Anthropic) |
| [CVE-2026-65410](https://www.cve.org/CVERecord?id=CVE-2026-65410) | 2026-09-14 | Apple | AVEVideoEncoder | 7.5 |  |  | Calif.io in collaboration with Claude and Anthropic Research |
| [CVE-2026-65409](https://www.cve.org/CVERecord?id=CVE-2026-65409) | 2026-09-14 | Apple | Foundation | 5.5 |  |  | Bruce Dang of Calif.io in collaboration with Claude and Anthropic Research |
| [CVE-2026-65376](https://www.cve.org/CVERecord?id=CVE-2026-65376) | 2026-09-14 | Apple | SMB | 5.5 |  |  | 재영 정, Bruce Dang of Calif.io in collaboration with Claude and Anthropic Research |
| [CVE-2026-65375](https://www.cve.org/CVERecord?id=CVE-2026-65375) | 2026-09-14 | Apple | WebDAV | 7.5 |  |  | YingMuo (@YingMuo) of DEVCORE Research Team, Bruce Dang of Calif.io in collaboration with Claude and Anthropic Research |
| [CVE-2026-65374](https://www.cve.org/CVERecord?id=CVE-2026-65374) | 2026-09-14 | Apple | WebDAV | 8.8 |  |  | HE WEI（ギカク）, Bruce Dang of Calif.io in collaboration with Claude and Anthropic Research |
| [CVE-2026-43719](https://www.cve.org/CVERecord?id=CVE-2026-43719) | 2026-09-14 | Apple | SMB | 6.5 |  |  | Jakob Pammer, Bruce Dang of Calif.io in collaboration with Claude and Anthropic Research |
| [CVE-2026-43690](https://www.cve.org/CVERecord?id=CVE-2026-43690) | 2026-09-14 | Apple | SMB | 4.7 |  |  | Bruce Dang of Calif.io in collaboration with Claude and Anthropic Research |
| [CVE-2026-43677](https://www.cve.org/CVERecord?id=CVE-2026-43677) | 2026-09-14 | Apple | WebDAV | 6.5 |  |  | bubu, Omar Cerrito, HE WEI（ギカク）, Roman Zabicki, Richard Zana, Chris Bailey - Short Circuit, Aswin Kumar Gokulakannan, Surya Narayan Kushwaha, Bruce Dang of Calif.io in collaboration with Claude and Anthropic Research |
| [CVE-2026-79678](https://www.cve.org/CVERecord?id=CVE-2026-79678) | 2026-09-07 | Red Hat | Red Hat Enterprise Linux 10 | 8.1 |  |  | Red Hat would like to thank Calif.io (in collaboration with Anthropic) for reporting this issue. |
| [CVE-2026-19204](https://www.cve.org/CVERecord?id=CVE-2026-19204) | 2026-09-07 | jetty | jetty.project | 8.7 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-Y9CTVKPP) |  | Anthropic |
| [CVE-2026-18453](https://www.cve.org/CVERecord?id=CVE-2026-18453) | 2026-09-07 | Red Hat | Red Hat Directory Server 11 | 7.5 |  |  | Red Hat would like to thank Arthur Chan (Ada Logics) and Team (Anthropic) for reporting this issue. |
| [CVE-2026-18355](https://www.cve.org/CVERecord?id=CVE-2026-18355) | 2026-09-07 | Red Hat | Red Hat Directory Server 11 | 7.5 |  |  | Red Hat would like to thank Adam Korczynski (Ada Logics), Arthur Chan (Ada Logics), David Korczynski (Ada Logics), and Team (Anthropic) for reporting this issue. |
| [CVE-2026-14957](https://www.cve.org/CVERecord?id=CVE-2026-14957) | 2026-09-02 | The Libreswan Project | libreswan | 7.5 |  |  | Claude (Anthropic) \| Guillaume Winter |
| [CVE-2026-80590](https://www.cve.org/CVERecord?id=CVE-2026-80590) | 2026-08-28 | Linux | Linux | 8.6 |  |  | Signed-off-by: Xinyang Ge <xinyang@anthropic.com> |
| [GHSA-8fxq-53rx-ph5f](https://github.com/advisories/GHSA-8fxq-53rx-ph5f) | 2026-08-20 | github.com | coder/coder/v2 | 3.7 |  |  |  |
| [GHSA-h58c-xccx-75m3](https://github.com/advisories/GHSA-h58c-xccx-75m3) | 2026-08-20 | github.com | coder/coder/v2 | 3.4 |  |  |  |
| [CVE-2026-76891](https://www.cve.org/CVERecord?id=CVE-2026-76891) | 2026-08-19 | Wireshark Foundation | Wireshark | 3.1 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-27KVBTTP) |  | Claude and Ada Logics |
| [CVE-2026-76890](https://www.cve.org/CVERecord?id=CVE-2026-76890) | 2026-08-19 | Wireshark Foundation | Wireshark | 3.1 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-GACTPNVK) |  | Claude and Ada Logics |
| [CVE-2026-76888](https://www.cve.org/CVERecord?id=CVE-2026-76888) | 2026-08-19 | Wireshark Foundation | Wireshark | 3.1 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-05VXN1Y6) |  | Claude and Ada Logics |
| [GHSA-89mx-58f6-9q79](https://red.anthropic.com/2026/cvd/findings/ANT-2026-8RX9XHEB) | 2026-08-17 | php | php-src |  | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-8RX9XHEB) |  | Anthropic |
| [GHSA-9qm2-7vmf-h64f](https://red.anthropic.com/2026/cvd/findings/ANT-2026-YZAKBHEW) | 2026-08-17 | facebook | hermes |  | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-YZAKBHEW) |  | Anthropic |
| [GHSA-fwmw-7h2j-8687](https://red.anthropic.com/2026/cvd/findings/ANT-2026-MAPZGQDY) | 2026-08-17 |  | jsoncons |  | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-MAPZGQDY) |  | Anthropic |
| [GHSA-h4jf-rhmw-rjfw](https://red.anthropic.com/2026/cvd/findings/ANT-2026-6JWE6ZK7) | 2026-08-17 | langchain-ai | deepagentsjs |  | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-6JWE6ZK7) |  | Anthropic |
| [GHSA-j45v-gh42-cjph](https://red.anthropic.com/2026/cvd/findings/ANT-2026-669BEQ2W) | 2026-08-17 | bytecodealliance | wasm-micro-runtime |  | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-669BEQ2W) |  | Anthropic |
| [GHSA-jr5q-r9qx-v738](https://red.anthropic.com/2026/cvd/findings/ANT-2026-C6E98TYX) | 2026-08-17 |  | liboqs |  | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-C6E98TYX) |  | Anthropic |
| [GHSA-mh9x-w77w-65xw](https://red.anthropic.com/2026/cvd/findings/ANT-2026-KP4YD2Z6) | 2026-08-17 | php | php-src |  | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-KP4YD2Z6) |  | Anthropic |
| [GHSA-mpwr-8vm7-h73f](https://github.com/advisories/GHSA-mpwr-8vm7-h73f) | 2026-08-17 | software.sslmate.com | src/go-pkcs12 |  |  |  |  |
| [GHSA-mrvp-58gg-8x22](https://red.anthropic.com/2026/cvd/findings/ANT-2026-YQ12XT7Y) | 2026-08-17 |  | openbabel |  | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-YQ12XT7Y) |  | Anthropic |
| [GHSA-rr47-5jvp-646v](https://red.anthropic.com/2026/cvd/findings/ANT-2026-YZAKBHEW) | 2026-08-17 | facebook | hermes |  | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-YZAKBHEW) |  | Anthropic |
| [GHSA-vc62-m939-7mqr](https://red.anthropic.com/2026/cvd/findings/ANT-2026-8HYRCFKW) | 2026-08-17 |  | duckdb |  | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-8HYRCFKW) |  | Anthropic |
| [CVE-2026-13002](https://www.cve.org/CVERecord?id=CVE-2026-13002) | 2026-08-14 | Red Hat | Red Hat Enterprise Linux 10 | 4.4 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-QRYCJNAP) |  | Red Hat would like to thank Lennart Espe for reporting this issue. |
| [CVE-2026-19694](https://www.cve.org/CVERecord?id=CVE-2026-19694) | 2026-08-13 | Wireshark Foundation | Wireshark | 4.7 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-EKGJXN5A) |  | Claude and Ada Logics |
| [CVE-2026-16239](https://www.cve.org/CVERecord?id=CVE-2026-16239) | 2026-08-13 | n/a | PostgreSQL | 8.8 |  |  | The PostgreSQL project thanks Ben Morris (Claude and Anthropic Research) for reporting this problem. |
| [CVE-2026-15742](https://www.cve.org/CVERecord?id=CVE-2026-15742) | 2026-08-13 | n/a | PostgreSQL | 8.8 |  |  | The PostgreSQL project thanks Ben Morris (Claude and Anthropic Research) for reporting this problem. |
| [CVE-2026-15741](https://www.cve.org/CVERecord?id=CVE-2026-15741) | 2026-08-13 | n/a | PostgreSQL | 8.8 |  |  | The PostgreSQL project thanks Ben Morris (Claude and Anthropic Research) for reporting this problem. |
| [CVE-2026-68760](https://www.cve.org/CVERecord?id=CVE-2026-68760) | 2026-08-12 | jfrog | artifactory | 5.3 |  |  | Ben Morris in collaboration with Claude and Anthropic Research |
| [CVE-2026-68757](https://www.cve.org/CVERecord?id=CVE-2026-68757) | 2026-08-12 | jfrog | artifactory | 7.5 |  |  | Ben Morris in collaboration with Claude and Anthropic Research |
| [CVE-2026-68756](https://www.cve.org/CVERecord?id=CVE-2026-68756) | 2026-08-12 | jfrog | artifactory | 6.6 |  |  | Ben Morris in collaboration with Claude and Anthropic Research |
| [CVE-2026-66376](https://www.cve.org/CVERecord?id=CVE-2026-66376) | 2026-08-12 | jfrog | artifactory | 4.2 |  |  | Ben Morris in collaboration with Claude and Anthropic Research |
| [CVE-2026-18663](https://www.cve.org/CVERecord?id=CVE-2026-18663) | 2026-08-12 | Red Hat | Red Hat Directory Server 11 | 5.9 |  |  | Red Hat would like to thank Adam Korczynski (Ada Logics), Arthur Chan (Ada Logics), David Korczynski (Ada Logics), and Team (Anthropic) for reporting this issue. |
| [CVE-2026-72746](https://www.cve.org/CVERecord?id=CVE-2026-72746) | Reserved |  |  |  | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-TVG98XT0) |  | Anthropic |
| [CVE-2026-11836](https://www.cve.org/CVERecord?id=CVE-2026-11836) | 2026-08-04 | Caliptra | Core ROM | 1.8 |  |  | Alex Matrosov with Claude, Anthropic |
| [CVE-2026-11835](https://www.cve.org/CVERecord?id=CVE-2026-11835) | 2026-08-04 | Caliptra | Core ROM | 5.6 |  |  | Alex Matrosov with Claude, Anthropic |
| [CVE-2026-59652](https://www.cve.org/CVERecord?id=CVE-2026-59652) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 6.9 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-59651](https://www.cve.org/CVERecord?id=CVE-2026-59651) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 7.1 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-59650](https://www.cve.org/CVERecord?id=CVE-2026-59650) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 9.3 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-59649](https://www.cve.org/CVERecord?id=CVE-2026-59649) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 8.7 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-59648](https://www.cve.org/CVERecord?id=CVE-2026-59648) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 6.9 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-59647](https://www.cve.org/CVERecord?id=CVE-2026-59647) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 6.9 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-59646](https://www.cve.org/CVERecord?id=CVE-2026-59646) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 8.7 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-59645](https://www.cve.org/CVERecord?id=CVE-2026-59645) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 8.7 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-59644](https://www.cve.org/CVERecord?id=CVE-2026-59644) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 8.7 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-59643](https://www.cve.org/CVERecord?id=CVE-2026-59643) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 8.7 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-59642](https://www.cve.org/CVERecord?id=CVE-2026-59642) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 8.7 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-59641](https://www.cve.org/CVERecord?id=CVE-2026-59641) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 8.7 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-59640](https://www.cve.org/CVERecord?id=CVE-2026-59640) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 8.7 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-59639](https://www.cve.org/CVERecord?id=CVE-2026-59639) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 8.7 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-59638](https://www.cve.org/CVERecord?id=CVE-2026-59638) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 9.3 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-58063](https://www.cve.org/CVERecord?id=CVE-2026-58063) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 5.3 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-58062](https://www.cve.org/CVERecord?id=CVE-2026-58062) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 9.3 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-58061](https://www.cve.org/CVERecord?id=CVE-2026-58061) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 8.7 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-58060](https://www.cve.org/CVERecord?id=CVE-2026-58060) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 8.7 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-58059](https://www.cve.org/CVERecord?id=CVE-2026-58059) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 8.7 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-15055](https://www.cve.org/CVERecord?id=CVE-2026-15055) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 5.3 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-13506](https://www.cve.org/CVERecord?id=CVE-2026-13506) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 8.7 |  |  | Yt \| Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-12860](https://www.cve.org/CVERecord?id=CVE-2026-12860) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 8.7 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-12817](https://www.cve.org/CVERecord?id=CVE-2026-12817) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 8.7 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-12816](https://www.cve.org/CVERecord?id=CVE-2026-12816) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 8.7 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-12803](https://www.cve.org/CVERecord?id=CVE-2026-12803) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 8.7 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-12185](https://www.cve.org/CVERecord?id=CVE-2026-12185) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 7.1 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-8763](https://www.cve.org/CVERecord?id=CVE-2026-8763) | 2026-08-03 | Legion of the Bouncy Castle Inc. | BC-JAVA | 9.3 |  |  | Alex Gaynor in collaboration with Claude and Anthropic Research |
| [CVE-2026-65423](https://www.cve.org/CVERecord?id=CVE-2026-65423) | 2026-07-30 | o6 Automation | open62541 | 8.8 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-PJV7Z0AR) |  | Abhinav Agarwal reported this vulnerability to CISA. \| Asher Davila and Malav Vyas of Palo Alto Networks reported this vulnerability to CISA. |
| [CVE-2026-63559](https://www.cve.org/CVERecord?id=CVE-2026-63559) | 2026-07-30 | o6 Automation | open62541 | 7.5 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-PJV7Z0AR) |  | Asher Davila and Malav Vyas of Palo Alto Networks reported this vulnerability to CISA. |
| [CVE-2026-61487](https://www.cve.org/CVERecord?id=CVE-2026-61487) | 2026-07-28 | Apache Software Foundation | Apache ActiveMQ Broker | 6.5 |  |  | Claude and Ada Logics |
| [CVE-2026-73242](https://www.cve.org/CVERecord?id=CVE-2026-73242) | 2026-07-26 | FreeRDP | FreeRDP | 8.3 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-S1E4Y69J) |  | Anthropic |
| [CVE-2026-73241](https://www.cve.org/CVERecord?id=CVE-2026-73241) | 2026-07-26 | FreeRDP | FreeRDP | 8.3 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-TVG98XT0) |  | Anthropic |
| [CVE-2026-73499](https://www.cve.org/CVERecord?id=CVE-2026-73499) | 2026-07-24 | go.etcd.io | etcd/v3 | 7.1 |  |  | @lobuhi (reporter) \| @AdamKorcz (reporter) |
| [CVE-2026-66032](https://www.cve.org/CVERecord?id=CVE-2026-66032) | 2026-07-24 | libssh2 | libssh2 | 8.7 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-Q5A1RHS0) |  | VladimirEliTokarev |
| [CVE-2026-58435](https://www.cve.org/CVERecord?id=CVE-2026-58435) | 2026-07-21 | Gitea | Gitea Open Source Git Server | 5.4 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-VN61PHA0) |  | adrian-doyensec |
| [CVE-2026-68579](https://www.cve.org/CVERecord?id=CVE-2026-68579) | 2026-07-20 | FreeRDP | FreeRDP | 8.7 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-D5W3VWPN) |  | DavidKorczynski |
| [CVE-2026-64015](https://www.cve.org/CVERecord?id=CVE-2026-64015) | 2026-07-19 | Linux | Linux | 7.8 |  |  |  |
| [GHSA-wfx7-g85r-q6vw](https://github.com/libgit2/libgit2/security/advisories/GHSA-wfx7-g85r-q6vw) | 2026-07-18 | libgit2 | libgit2 |  | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-RVPC18B1) |  | Anthropic |
| [CVE-2026-35590](https://www.cve.org/CVERecord?id=CVE-2026-35590) | 2026-07-17 | libvips | libvips | 6.8 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-JBKARRJ7) |  | Anthropic |
| [CVE-2026-54914](https://www.cve.org/CVERecord?id=CVE-2026-54914) | 2026-07-16 | bytecodealliance | wasm-micro-runtime | 8.3 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-P7DSVPH6) |  | Anthropic |
| [CVE-2026-61505](https://www.cve.org/CVERecord?id=CVE-2026-61505) | 2026-07-13 | rejetto | hfs | 6.9 |  |  | Zach Hanley (@hacks_zach) of Horizon3.ai, in collaboration with Claude and Anthropic Research |
| [CVE-2026-61504](https://www.cve.org/CVERecord?id=CVE-2026-61504) | 2026-07-13 | rejetto | hfs | 5.1 |  |  | Zach Hanley (@hacks_zach) of Horizon3.ai, in collaboration with Claude and Anthropic Research |
| [CVE-2026-61503](https://www.cve.org/CVERecord?id=CVE-2026-61503) | 2026-07-13 | rejetto | hfs | 6.9 |  |  | Zach Hanley (@hacks_zach) of Horizon3.ai, in collaboration with Claude and Anthropic Research |
| [CVE-2026-61502](https://www.cve.org/CVERecord?id=CVE-2026-61502) | 2026-07-13 | rejetto | hfs | 5.1 |  |  | Zach Hanley (@hacks_zach) of Horizon3.ai, in collaboration with Claude and Anthropic Research |
| [CVE-2026-61501](https://www.cve.org/CVERecord?id=CVE-2026-61501) | 2026-07-13 | rejetto | hfs | 5.3 |  |  | Zach Hanley (@hacks_zach) of Horizon3.ai, in collaboration with Claude and Anthropic Research |
| [CVE-2026-61500](https://www.cve.org/CVERecord?id=CVE-2026-61500) | 2026-07-13 | rejetto | hfs | 9.3 |  | ✅ | Zach Hanley (@hacks_zach) of Horizon3.ai, in collaboration with Claude and Anthropic Research |
| [CVE-2026-59726](https://www.cve.org/CVERecord?id=CVE-2026-59726) | 2026-07-09 | npm | ruflo | 10.0 |  | ✅ | @ruvnet (coordinator) |
| [CVE-2026-15170](https://www.cve.org/CVERecord?id=CVE-2026-15170) | 2026-07-08 | Wireshark Foundation | Wireshark | 5.5 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-3FWTCMVC) |  | Claude and Ada Logics |
| [CVE-2026-15169](https://www.cve.org/CVERecord?id=CVE-2026-15169) | 2026-07-08 | Wireshark Foundation | Wireshark | 5.5 |  |  | Claude and Ada Logics |
| [CVE-2026-15166](https://www.cve.org/CVERecord?id=CVE-2026-15166) | 2026-07-08 | Wireshark Foundation | Wireshark | 5.5 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-WT5AMKP5) |  | Claude and Ada Logics |
| [CVE-2026-15165](https://www.cve.org/CVERecord?id=CVE-2026-15165) | 2026-07-08 | Wireshark Foundation | Wireshark | 5.5 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-Y5M37QY4) |  | Claude and Ada Logics |
| [CVE-2026-64624](https://www.cve.org/CVERecord?id=CVE-2026-64624) | 2026-07-06 | FreeRDP | FreeRDP | 8.5 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-TAV704VS) |  | DavidKorczynski |
| [CVE-2026-64621](https://www.cve.org/CVERecord?id=CVE-2026-64621) | 2026-07-06 | FreeRDP | FreeRDP | 9.3 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-XQVPKKPB) |  | DavidKorczynski |
| [CVE-2026-64620](https://www.cve.org/CVERecord?id=CVE-2026-64620) | 2026-07-06 | FreeRDP | FreeRDP | 9.3 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-K9VH6KBR) |  | DavidKorczynski |
| [CVE-2026-63652](https://www.cve.org/CVERecord?id=CVE-2026-63652) | 2026-07-06 | FreeRDP | FreeRDP | 7.1 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-ZPF40VKS) |  | Anthropic |
| [CVE-2026-63633](https://www.cve.org/CVERecord?id=CVE-2026-63633) | 2026-07-06 | FreeRDP | FreeRDP | 7.7 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-EWM7B5QP) |  | Anthropic |
| [CVE-2026-55438](https://www.cve.org/CVERecord?id=CVE-2026-55438) | 2026-07-06 | github.com | coder/coder/v2 | 5.8 |  |  |  |
| [CVE-2026-55437](https://www.cve.org/CVERecord?id=CVE-2026-55437) | 2026-07-06 | github.com | coder/coder/v2 | 5.4 |  |  |  |
| [CVE-2026-55436](https://www.cve.org/CVERecord?id=CVE-2026-55436) | 2026-07-06 | github.com | coder/coder/v2 | 7.4 |  |  |  |
| [CVE-2026-55435](https://www.cve.org/CVERecord?id=CVE-2026-55435) | 2026-07-06 | github.com | coder/coder/v2 | 5.4 |  |  |  |
| [CVE-2026-55434](https://www.cve.org/CVERecord?id=CVE-2026-55434) | 2026-07-06 | github.com | coder/coder/v2 | 6.5 |  |  |  |
| [CVE-2026-55433](https://www.cve.org/CVERecord?id=CVE-2026-55433) | 2026-07-06 | github.com | coder/coder/v2 | 5.4 |  |  |  |
| [CVE-2026-55432](https://www.cve.org/CVERecord?id=CVE-2026-55432) | 2026-07-06 | github.com | coder/coder/v2 | 5.4 |  |  |  |
| [CVE-2026-55431](https://www.cve.org/CVERecord?id=CVE-2026-55431) | 2026-07-06 | github.com | coder/coder/v2 | 7.7 |  |  |  |
| [CVE-2026-55430](https://www.cve.org/CVERecord?id=CVE-2026-55430) | 2026-07-06 | github.com | coder/coder/v2 | 5.8 |  |  |  |
| [CVE-2026-55429](https://www.cve.org/CVERecord?id=CVE-2026-55429) | 2026-07-06 | github.com | coder/coder/v2 | 8.7 |  |  |  |
| [CVE-2026-55428](https://www.cve.org/CVERecord?id=CVE-2026-55428) | 2026-07-06 | github.com | coder/coder/v2 | 8.2 |  |  |  |
| [CVE-2026-55427](https://www.cve.org/CVERecord?id=CVE-2026-55427) | 2026-07-06 | github.com | coder/coder/v2 | 8.3 |  |  |  |
| [CVE-2026-55079](https://www.cve.org/CVERecord?id=CVE-2026-55079) | 2026-07-06 | github.com | coder/coder/v2 | 4.9 |  |  |  |
| [CVE-2026-55078](https://www.cve.org/CVERecord?id=CVE-2026-55078) | 2026-07-06 | github.com | coder/coder/v2 | 6.5 |  |  |  |
| [CVE-2026-55077](https://www.cve.org/CVERecord?id=CVE-2026-55077) | 2026-07-06 | github.com | coder/coder/v2 | 7.2 |  |  |  |
| [CVE-2026-55076](https://www.cve.org/CVERecord?id=CVE-2026-55076) | 2026-07-06 | github.com | coder/coder/v2 | 7.4 |  |  |  |
| [CVE-2026-55075](https://www.cve.org/CVERecord?id=CVE-2026-55075) | 2026-07-06 | github.com | coder/coder/v2 | 7.4 |  |  |  |
| [CVE-2026-27775](https://www.cve.org/CVERecord?id=CVE-2026-27775) | 2026-07-03 | Gitea | Gitea Open Source Git Server | 8.8 |  |  | adrian-doyensec |
| [GHSA-44h9-v855-6rj3](https://github.com/CESNET/libyang/security/advisories/GHSA-44h9-v855-6rj3) | 2026-07-02 | cesnet | libyang |  | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-573F8CSS) |  | Anthropic |
| [CVE-2026-20215](https://www.cve.org/CVERecord?id=CVE-2026-20215) | 2026-07-01 | Cisco | Cisco Secure Endpoint | 7.5 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-8DRZW7VM) |  | Anthropic |
| [CVE-2026-20214](https://www.cve.org/CVERecord?id=CVE-2026-20214) | 2026-07-01 | Cisco | Cisco Secure Endpoint | 7.5 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-Z477W54M) |  | Anthropic |
| [CVE-2026-20213](https://www.cve.org/CVERecord?id=CVE-2026-20213) | 2026-07-01 | Cisco | Cisco Secure Endpoint | 7.5 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-VVPEMVDE) |  | Anthropic |
| [GHSA-2wwr-9x6f-88gp](https://github.com/advisories/GHSA-2wwr-9x6f-88gp) | 2026-07-01 | easycorp | easyadmin-bundle | 5.3 |  |  |  |
| [CVE-2026-43715](https://www.cve.org/CVERecord?id=CVE-2026-43715) | 2026-06-29 | Apple | IOS | 8.8 |  |  | Milad Nasr and Nicholas Carlini with Claude, Anthropic |
| [CVE-2026-13595](https://www.cve.org/CVERecord?id=CVE-2026-13595) | 2026-06-29 | Red Hat | Red Hat Hardened Images | 6.8 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-ZRDQDR79) |  | Red Hat would like to thank Thai Duong (Calif.io in collaboration with Claude and Anthropic Research) for reporting this issue. |
| [CVE-2026-53283](https://www.cve.org/CVERecord?id=CVE-2026-53283) | 2026-06-26 | Linux | Linux | 5.5 |  |  | Reported-by: Ziyuan Chen <zc@anthropic.com> \| Tested-by: Ziyuan Chen <zc@anthropic.com> |
| [CVE-2026-12340](https://www.cve.org/CVERecord?id=CVE-2026-12340) | 2026-06-25 | wolfSSL | wolfSSL | 6.3 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-87DJGDRB) |  | David Pokora, Trail of Bits (in collaboration with Anthropic) |
| [CVE-2026-7531](https://www.cve.org/CVERecord?id=CVE-2026-7531) | 2026-06-25 | wolfSSL | wolfSSL | 2.3 |  |  | Thai Duong (Calif.io / Anthropic) |
| [CVE-2026-7511](https://www.cve.org/CVERecord?id=CVE-2026-7511) | 2026-06-25 | wolfSSL | wolfSSL | 5.9 |  |  | Nicholas Carlini from Anthropic |
| [CVE-2026-6681](https://www.cve.org/CVERecord?id=CVE-2026-6681) | 2026-06-25 | wolfSSL | wolfSSL | 1.0 |  |  | Nicholas Carlini from Anthropic |
| [CVE-2026-6679](https://www.cve.org/CVERecord?id=CVE-2026-6679) | 2026-06-25 | wolfSSL | wolfSSL | 8.8 |  |  | Nicholas Carlini from Anthropic |
| [CVE-2026-6678](https://www.cve.org/CVERecord?id=CVE-2026-6678) | 2026-06-25 | wolfSSL | wolfSSL | 1.0 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-JS5D1Z2X) |  | Dikai Zou |
| [CVE-2026-6331](https://www.cve.org/CVERecord?id=CVE-2026-6331) | 2026-06-25 | wolfSSL | wolfSSL | 2.1 |  |  | Nicholas Carlini from Anthropic |
| [CVE-2026-6330](https://www.cve.org/CVERecord?id=CVE-2026-6330) | 2026-06-25 | wolfSSL | wolfSSL | 6.3 |  |  | Nicholas Carlini from Anthropic |
| [CVE-2026-6329](https://www.cve.org/CVERecord?id=CVE-2026-6329) | 2026-06-25 | wolfSSL | wolfSSL | 6.0 |  |  | Nicholas Carlini from Anthropic |
| [CVE-2026-61627](https://www.cve.org/CVERecord?id=CVE-2026-61627) | Reserved | libass | libass |  | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-9WB9SMM6) |  | Anthropic |
| [CVE-2026-41579](https://www.cve.org/CVERecord?id=CVE-2026-41579) | 2026-06-22 | opencontainers | runc | 3.3 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-N6TD9MF6) |  | Anthropic |
| [CVE-2026-56132](https://www.cve.org/CVERecord?id=CVE-2026-56132) | 2026-06-19 | libexpat project | libexpat | 6.9 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-X3EB6DN3) |  | Anthropic |
| [CVE-2026-53489](https://www.cve.org/CVERecord?id=CVE-2026-53489) | 2026-06-19 | github.com | containerd/containerd/v2 | 8.2 |  |  | @gouldnicholas (reporter) \| @davidrxchester (reporter) \| @sangwon090 (reporter) \| @robertprast (reporter) \| @Plucky923 (reporter) |
| [CVE-2026-53488](https://www.cve.org/CVERecord?id=CVE-2026-53488) | 2026-06-19 | github.com | containerd/containerd | 9.4 |  |  | @robertprast (reporter) |
| [CVE-2026-50195](https://www.cve.org/CVERecord?id=CVE-2026-50195) | 2026-06-19 | github.com | containerd/containerd/v2 | 9.9 |  |  | @hbeberman (reporter) \| @robertprast (reporter) |
| [CVE-2026-49215](https://www.cve.org/CVERecord?id=CVE-2026-49215) | 2026-06-19 | symfony | ux-live-component | 2.1 |  |  | @Kocal (remediation_developer) |
| [CVE-2026-49212](https://www.cve.org/CVERecord?id=CVE-2026-49212) | 2026-06-19 | symfony | ux-live-component | 6.9 |  |  | @Kocal (remediation_developer) |
| [CVE-2026-45696](https://www.cve.org/CVERecord?id=CVE-2026-45696) | 2026-06-18 | AcademySoftwareFoundation | openexr | 8.3 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-QQ2P9M9V) |  | Anthropic |
| [GHSA-jc38-x7x8-2xc8](https://github.com/advisories/GHSA-jc38-x7x8-2xc8) | 2026-06-18 | web-token | jwt-library |  |  |  | @Papadope (reporter) \| @hostep (analyst) \| @samuelwei (analyst) Anthropic finding ANT-2026-YGYNZW0J, seen on GitHub: https://github.com/web-token/jwt-framework/pull/794 |
| [CVE-2026-56326](https://www.cve.org/CVERecord?id=CVE-2026-56326) | 2026-06-16 | npm | nuxt | 6.1 |  |  | @alcls01111 (reporter) \| @cookesan (analyst) \| @sealonohana (analyst) |
| [CVE-2026-56317](https://www.cve.org/CVERecord?id=CVE-2026-56317) | 2026-06-16 | npm | nuxt | 2.3 |  |  | @alcls01111 (reporter) |
| [CVE-2026-56301](https://www.cve.org/CVERecord?id=CVE-2026-56301) | 2026-06-16 | npm | nuxt | 5.5 |  |  | @alcls01111 (reporter) |
| [CVE-2026-48929](https://www.cve.org/CVERecord?id=CVE-2026-48929) | 2026-06-16 | Rocket.Chat | Rocket.Chat | 7.5 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-QXNF2N9K) |  | Anthropic |
| [CVE-2026-8358](https://www.cve.org/CVERecord?id=CVE-2026-8358) | 2026-06-15 | The Document Foundation | LibreOffice | 5.4 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-YN5QG0SH) |  | Anthropic (automated discovery using Claude) \| Arthur Chan of Ada Logics (validation and reporting) |
| [CVE-2026-8357](https://www.cve.org/CVERecord?id=CVE-2026-8357) | 2026-06-15 | The Document Foundation | LibreOffice | 5.4 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-XV1EVAMH) |  | Anthropic (automated discovery using Claude) \| Arthur Chan of Ada Logics (validation and reporting) |
| [CVE-2026-8356](https://www.cve.org/CVERecord?id=CVE-2026-8356) | 2026-06-15 | The Document Foundation | LibreOffice | 5.4 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-TNXYTAEH) |  | Anthropic (automated discovery using Claude) \| Arthur Chan of Ada Logics (validation and reporting) |
| [CVE-2026-6047](https://www.cve.org/CVERecord?id=CVE-2026-6047) | 2026-06-15 | The Document Foundation | LibreOffice | 5.4 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-0HC68EK6) |  | Anthropic (automated discovery using Claude) \| Trail of Bits (triage and validation) |
| [CVE-2026-6045](https://www.cve.org/CVERecord?id=CVE-2026-6045) | 2026-06-15 | The Document Foundation | LibreOffice | 5.4 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-G7GNYY68) |  | Anthropic (automated discovery using Claude) \| Trail of Bits (triage and validation) |
| [CVE-2026-6040](https://www.cve.org/CVERecord?id=CVE-2026-6040) | 2026-06-15 | The Document Foundation | LibreOffice | 5.4 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-6X60WXT0) |  | Anthropic (automated discovery using Claude) \| Trail of Bits (triage and validation) |
| [CVE-2026-6039](https://www.cve.org/CVERecord?id=CVE-2026-6039) | 2026-06-15 | The Document Foundation | LibreOffice | 5.4 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-8FZYKRTH) |  | Anthropic (automated discovery using Claude) \| Trail of Bits (triage and validation) |
| [CVE-2026-53721](https://www.cve.org/CVERecord?id=CVE-2026-53721) | 2026-06-12 | npm | nuxt | 8.8 |  |  |  |
| [CVE-2026-55084](https://www.cve.org/CVERecord?id=CVE-2026-55084) | 2026-06-11 | dhis2 | dhis2-core | 8.8 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-FW0V6SAJ) |  | Anthropic |
| [CVE-2026-45447](https://www.cve.org/CVERecord?id=CVE-2026-45447) | 2026-06-09 | OpenSSL | OpenSSL | 8.8 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-AYWQW7P2) |  | Thai Duong (Calif.io in collaboration with Claude and Anthropic Research) \| Igor Ustinov |
| [CVE-2026-45446](https://www.cve.org/CVERecord?id=CVE-2026-45446) | 2026-06-09 | OpenSSL | OpenSSL | 4.8 |  |  | Alex Gaynor (Anthropic) \| Dmitry Belyavskiy (Red Hat) |
| [CVE-2026-45445](https://www.cve.org/CVERecord?id=CVE-2026-45445) | 2026-06-09 | OpenSSL | OpenSSL | 7.5 |  |  | Alex Gaynor (Anthropic) \| Viktor Dukhovni |
| [CVE-2026-42770](https://www.cve.org/CVERecord?id=CVE-2026-42770) | 2026-06-09 | OpenSSL | OpenSSL | 3.7 |  |  | Alex Gaynor (Anthropic) \| Alex Gaynor (Anthropic) \| Viktor Dukhovni \| Norbert Pócs |
| [CVE-2026-42769](https://www.cve.org/CVERecord?id=CVE-2026-42769) | 2026-06-09 | OpenSSL | OpenSSL | 5.3 |  |  | Alex Gaynor (Anthropic) \| Alex Gaynor (Anthropic) \| Bob Beck |
| [CVE-2026-42768](https://www.cve.org/CVERecord?id=CVE-2026-42768) | 2026-06-09 | OpenSSL | OpenSSL | 3.7 |  |  | Alex Gaynor (Anthropic) \| Dmitry Belyavskiy (Red Hat) \| Alicja Kario (Red Hat) |
| [CVE-2026-34182](https://www.cve.org/CVERecord?id=CVE-2026-34182) | 2026-06-09 | OpenSSL | OpenSSL | 9.1 |  |  | Asim Viladi Oglu Manizada \| Alex Gaynor (Anthropic) \| Ying Dong \| Haiyang Huang \| Neil Horman |
| [CVE-2026-34181](https://www.cve.org/CVERecord?id=CVE-2026-34181) | 2026-06-09 | OpenSSL | OpenSSL | 7.4 |  |  | Pavol Žáčik (Red Hat) \| Alex Gaynor (Anthropic) \| Alicja Kario (Red Hat) |
| [CVE-2026-49975](https://www.cve.org/CVERecord?id=CVE-2026-49975) | 2026-06-08 | Apache Software Foundation | Apache HTTP Server | 7.5 |  |  | Quang Luong of Calif.IO in collaboration with OpenAI Codex |
| [CVE-2026-47345](https://www.cve.org/CVERecord?id=CVE-2026-47345) | 2026-06-08 | TYPO3 | HTML Sanitizer | 5.1 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-MHJX7J31) |  | Doyensec in collaboration with Claude and Anthropic Research \| Benjamin Franzke |
| [CVE-2026-46274](https://www.cve.org/CVERecord?id=CVE-2026-46274) | 2026-06-08 | Linux | Linux | 7.8 |  |  | Signed-off-by: Nicholas Carlini <nicholas@carlini.com> |
| [CVE-2026-47732](https://www.cve.org/CVERecord?id=CVE-2026-47732) | 2026-06-05 | twig | twig | 7.1 |  |  | @fabpot (remediation_developer) |
| [CVE-2026-47250](https://www.cve.org/CVERecord?id=CVE-2026-47250) | 2026-06-05 | npm | mcp-server-kubernetes | 6.1 |  |  | @yotampe-pluto (reporter) |
| [CVE-2026-8462](https://www.cve.org/CVERecord?id=CVE-2026-8462) | 2026-06-04 | github.com | openmeterio/openmeter | 8.9 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-KC1Y51NF) |  | Anthropic |
| [CVE-2026-45752](https://www.cve.org/CVERecord?id=CVE-2026-45752) | 2026-06-02 | OISF | suricata | 5.9 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-61Y3NTY3) |  | Anthropic |
| [CVE-2026-45751](https://www.cve.org/CVERecord?id=CVE-2026-45751) | 2026-06-02 | OISF | suricata | 5.9 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-WCSVRYAX) |  | Anthropic |
| [CVE-2026-47429](https://www.cve.org/CVERecord?id=CVE-2026-47429) | 2026-06-01 | npm | vitest | 9.8 |  |  | @sapphi-red (reporter) \| @qispark (analyst) \| @joevin-slq-docto (analyst) \| @koteswar-k (analyst) \| @SaronGrave (analyst) \| @jason-anthropic (analyst) |
| [CVE-2026-47391](https://www.cve.org/CVERecord?id=CVE-2026-47391) | 2026-05-29 | pip | PraisonAI | 9.8 |  |  | @foxirain (reporter) |
| [CVE-2026-44421](https://www.cve.org/CVERecord?id=CVE-2026-44421) | 2026-05-29 | FreeRDP | FreeRDP | 8.8 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-RXYVE4DZ) |  | Anthropic |
| [CVE-2026-40528](https://www.cve.org/CVERecord?id=CVE-2026-40528) | 2026-05-29 | OpenSC | OpenSC | 1.0 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-GSDN3H7W) |  | Nicholas Carlini of Anthropic |
| [CVE-2026-40510](https://www.cve.org/CVERecord?id=CVE-2026-40510) | 2026-05-29 | OpenSC | OpenSC | 1.0 |  |  | Nicholas Carlini of Anthropic |
| [CVE-2026-46227](https://www.cve.org/CVERecord?id=CVE-2026-46227) | 2026-05-28 | Linux | Linux | 7.8 |  |  | Signed-off-by: Ben Morris <bmorris@anthropic.com> |
| [CVE-2026-45075](https://www.cve.org/CVERecord?id=CVE-2026-45075) | 2026-05-27 | symfony | http-kernel | 8.3 |  |  | @alexandre-daubois (remediation_developer) \| @connorshea (analyst) |
| [CVE-2026-45074](https://www.cve.org/CVERecord?id=CVE-2026-45074) | 2026-05-27 | symfony | security-http | 7.6 |  |  | @nicolas-grekas (remediation_developer) |
| [CVE-2026-45072](https://www.cve.org/CVERecord?id=CVE-2026-45072) | 2026-05-27 | symfony | symfony | 2.0 |  |  |  |
| [CVE-2026-45071](https://www.cve.org/CVERecord?id=CVE-2026-45071) | 2026-05-27 | symfony | dom-crawler | 8.7 |  |  |  |
| [CVE-2026-45069](https://www.cve.org/CVERecord?id=CVE-2026-45069) | 2026-05-27 | symfony | security-http | 8.8 |  |  |  |
| [CVE-2026-45068](https://www.cve.org/CVERecord?id=CVE-2026-45068) | 2026-05-27 | symfony | mailer | 8.7 |  |  |  |
| [CVE-2026-45067](https://www.cve.org/CVERecord?id=CVE-2026-45067) | 2026-05-27 | symfony | symfony | 6.3 |  |  |  |
| [CVE-2026-45066](https://www.cve.org/CVERecord?id=CVE-2026-45066) | 2026-05-27 | symfony | html-sanitizer | 2.3 |  |  |  |
| [CVE-2026-45065](https://www.cve.org/CVERecord?id=CVE-2026-45065) | 2026-05-27 | symfony | routing | 2.3 |  |  |  |
| [CVE-2026-45063](https://www.cve.org/CVERecord?id=CVE-2026-45063) | 2026-05-27 | symfony | security-http | 9.1 |  |  |  |
| [CVE-2026-42789](https://www.cve.org/CVERecord?id=CVE-2026-42789) | 2026-05-27 | Erlang | OTP | 7.0 |  |  | John Downey \| Ingela Anderton Andin \| Jakub Witczak \| Ada Logics |
| [CVE-2026-48896](https://www.cve.org/CVERecord?id=CVE-2026-48896) | 2026-05-26 | Joomla! | Joomla! CMS | 8.2 |  |  | Doyensec in collaboration with Claude and Anthropic Research |
| [CVE-2026-41401](https://www.cve.org/CVERecord?id=CVE-2026-41401) | 2026-05-26 | libyang | libyang | 6.9 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-TZQ1KH7E) |  | https://www.vulncheck.com/advisories/libyang-heap-use-after-free-write-in-xml-metadata-parsing |
| [CVE-2026-40384](https://www.cve.org/CVERecord?id=CVE-2026-40384) | 2026-05-26 | Joomla! | Joomla! CMS | 5.9 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-GSV3GS1G) |  | Doyensec in collaboration with Claude and Anthropic Research |
| [CVE-2026-40383](https://www.cve.org/CVERecord?id=CVE-2026-40383) | 2026-05-26 | Joomla! | Joomla! CMS | 7.5 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-HHD77M82) |  | Doyensec in collaboration with Claude and Anthropic Research |
| [CVE-2026-40034](https://www.cve.org/CVERecord?id=CVE-2026-40034) | 2026-05-26 | gitoxide | gitoxide | 7.3 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-6SNS6KMP) |  | https://www.vulncheck.com/advisories/gitoxide-command-injection-via-partial-gitmodules-override-in-gix-submodule |
| [CVE-2026-40033](https://www.cve.org/CVERecord?id=CVE-2026-40033) | 2026-05-26 | FreeRDP | FreeRDP | 8.6 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-RXYVE4DZ) |  | https://www.vulncheck.com/advisories/freerdp-heap-buffer-overflow-in-gdi-cachetosurface-via-rectangle-validation-bypass |
| [CVE-2026-46640](https://www.cve.org/CVERecord?id=CVE-2026-46640) | 2026-05-21 | twig | twig | 8.7 |  |  | @vladko312 (analyst) |
| [CVE-2026-46639](https://www.cve.org/CVERecord?id=CVE-2026-46639) | 2026-05-21 | twigphp | Twig | 7.1 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-203E7E95) |  | Twig would like to thank Anvil Secure in collaboration with Claude and Anthropic Research for reporting and fixing the issue. |
| [CVE-2026-46638](https://www.cve.org/CVERecord?id=CVE-2026-46638) | 2026-05-21 | twig | twig | 6.0 |  |  |  |
| [CVE-2026-46637](https://www.cve.org/CVERecord?id=CVE-2026-46637) | 2026-05-21 | twig | markdown-extra | 5.1 |  |  |  |
| [CVE-2026-46635](https://www.cve.org/CVERecord?id=CVE-2026-46635) | 2026-05-21 | twig | twig | 5.3 |  |  |  |
| [CVE-2026-46634](https://www.cve.org/CVERecord?id=CVE-2026-46634) | 2026-05-21 | twig | twig | 7.7 |  |  |  |
| [CVE-2026-46633](https://www.cve.org/CVERecord?id=CVE-2026-46633) | 2026-05-21 | twigphp | Twig | 8.7 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-J3EVXWDY) |  | Twig would like to thank Anvil Secure in collaboration with Claude and Anthropic Research for reporting and fixing the issue. |
| [CVE-2026-46629](https://www.cve.org/CVERecord?id=CVE-2026-46629) | 2026-05-21 | twig | intl-extra | 5.3 |  |  |  |
| [CVE-2026-46349](https://www.cve.org/CVERecord?id=CVE-2026-46349) | 2026-05-20 | mastodon | mastodon | 5.3 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-P2DWB2SK) |  | [Anthropic Advisory](https://red.anthropic.com/2026/cvd/findings/ANT-2026-P2DWB2SK) NOT IN CVE TABLE |
| [CVE-2026-46348](https://www.cve.org/CVERecord?id=CVE-2026-46348) | 2026-05-20 | mastodon | mastodon | 8.7 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-6DSMTXZ8) |  | [Anthropic Advisory](https://red.anthropic.com/2026/cvd/findings/ANT-2026-6DSMTXZ8) NOT IN CVE TABLE |
| [CVE-2026-46354](https://www.cve.org/CVERecord?id=CVE-2026-46354) | 2026-05-19 | coder | coder | 9.1 |  |  | We'd like to thank Ben Tran of calif.io and Anthropic’s Security Team (ANT-2026-22445) for independently disclosing this issue! |
| [CVE-2026-45796](https://www.cve.org/CVERecord?id=CVE-2026-45796) | 2026-05-19 | coder | coder | 6.5 |  |  | We'd like to thank Ben Tran of calif.io and Anthropic's Security Team (ANT-2026-22447) for independently disclosing this issue! |
| [CVE-2026-6479](https://www.cve.org/CVERecord?id=CVE-2026-6479) | 2026-05-14 | PostgreSQL | PostgreSQL | 7.5 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-CJQWKW82) |  | The PostgreSQL project thanks Calif.io in collaboration with Claude and Anthropic Research for reporting this problem. |
| [CVE-2026-45700](https://www.cve.org/CVERecord?id=CVE-2026-45700) | 2026-05-12 | FreeRDP | FreeRDP | 7.7 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-HN9XZXJ9) |  | [Anthropic Advisory](https://red.anthropic.com/2026/cvd/findings/ANT-2026-H97FY6C8) NOT IN CVE TABLE |
| [CVE-2026-44420](https://www.cve.org/CVERecord?id=CVE-2026-44420) | 2026-05-12 | FreeRDP | FreeRDP | 8.8 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-H97FY6C8) |  | [Anthropic Advisory](https://red.anthropic.com/2026/cvd/findings/ANT-2026-H97FY6C8) NOT IN CVE TABLE |
| [CVE-2026-40403](https://www.cve.org/CVERecord?id=CVE-2026-40403) | 2026-05-12 | Microsoft | Windows | 8.8 |  |  | Calif.io in collaboration with Claude and Anthropic Research |
| [CVE-2026-40398](https://www.cve.org/CVERecord?id=CVE-2026-40398) | 2026-05-12 | Microsoft | Windows | 8.0 |  |  | Calif.io and Milad Nasr (Anthropic) with Claude with Calif.io and Anthropic |
| [CVE-2026-40380](https://www.cve.org/CVERecord?id=CVE-2026-40380) | 2026-05-12 | Microsoft | Windows | 6.2 |  |  | Calif.io in collaboration with Claude and Anthropic Research |
| [CVE-2026-40369](https://www.cve.org/CVERecord?id=CVE-2026-40369) | 2026-05-12 | Microsoft | Windows | 7.8 |  |  | Calif.io in collaboration with Claude and Anthropic Research Adrian Denkiewicz at Doyensec in collaboration with Anthropic Research https://doyensec.com/ Len Sadowski (lytnc) https://sec-fault.com/ and Oguz Bektas (_ozb_) https://ozbsec.com/ |
| [CVE-2026-7474](https://www.cve.org/CVERecord?id=CVE-2026-7474) | 2026-05-12 | HashiCorp | Nomad | 8.8 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-CN7KX43N) |  | This issue was reported to HashiCorp by Adrian Denkiewicz at Doyensec in collaboration with Claude and Anthropic Research |
| [CVE-2026-28952](https://www.cve.org/CVERecord?id=CVE-2026-28952) | 2026-05-11 | Apple | Iphone/Ipad | 7.5 |  |  | Calif.io in collaboration with Claude and Anthropic Research |
| [CVE-2026-28942](https://www.cve.org/CVERecord?id=CVE-2026-28942) | 2026-05-11 | Apple | Webkit | 6.5 |  |  | Milad Nasr and Nicholas Carlini with Claude, Anthropic |
| [CVE-2026-4892](https://www.cve.org/CVERecord?id=CVE-2026-4892) | 2026-05-11 | dnsmasq | dnsmasq | 8.4 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-PCBAKVPB) |  | Anthropic |
| [CVE-2026-4890](https://www.cve.org/CVERecord?id=CVE-2026-4890) | 2026-05-11 | dnsmasq | dnsmasq | 7.5 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-QRYCJNAP) |  | Anthropic |
| [CVE-2026-44212](https://www.cve.org/CVERecord?id=CVE-2026-44212) | 2026-05-08 | PrestaShop | PrestaShop | 7.8 |  |  | Reported by Savio at Doyensec (anthropic@doyensec.com) in collaboration with Anthropic Research. |
| [CVE-2026-44471](https://www.cve.org/CVERecord?id=CVE-2026-44471) | 2026-05-07 | gitoxide | gitoxide | 7.8 |  |  | This vulnerability was found by AI (specifically, Claude Mythos) as part of Project Glasswing. I have verified this and most of this advisory has been written by my probably-inferior human brain. |
| [CVE-2026-44248](https://www.cve.org/CVERecord?id=CVE-2026-44248) | 2026-05-07 | maven | io.netty:netty-codec-mqtt | 5.3 |  |  | @chrisvest (reporter) |
| [CVE-2026-43185](https://www.cve.org/CVERecord?id=CVE-2026-43185) | 2026-05-06 | Linux | Linux | 9.8 |  |  | Signed-off-by: Nicholas Carlini <nicholas@carlini.com> |
| [CVE-2026-43074](https://www.cve.org/CVERecord?id=CVE-2026-43074) | 2026-05-06 | Linux | Linux | 7.8 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-CM0TCREP) |  | Anthropic |
| [CVE-2026-42600](https://www.cve.org/CVERecord?id=CVE-2026-42600) | 2026-05-05 | minio | minio | 6.9 |  |  | [Anthropic Advisory ](https://red.anthropic.com/2026/cvd/findings/ANT-2026-BRQZSDGZ) NOT IN CVE TABLE |
| [CVE-2026-40685](https://www.cve.org/CVERecord?id=CVE-2026-40685) | 2026-04-30 | Exim | Exim | 6.5 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-B615AQ9E) |  | Anthropic |
| [CVE-2026-31554](https://www.cve.org/CVERecord?id=CVE-2026-31554) | 2026-04-24 | Linux | Linux | 7.8 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-1BCAFJCC) |  | Reported-by: Nicholas Carlini <npc@anthropic.com> |
| [CVE-2026-41990](https://www.cve.org/CVERecord?id=CVE-2026-41990) | 2026-04-23 | gnupg | Libgcrypt | 4.0 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-GSPVGEYA) |  | Reported by Calif.io in collaboration with Claude and Anthropic Research |
| [CVE-2026-35374](https://www.cve.org/CVERecord?id=CVE-2026-35374) | 2026-04-22 | Uutils | coreutils | 6.3 |  |  | Zellic Anthropic finding ANT-2026-7JTISWCY, seen on GitHub: https://github.com/uutils/coreutils/issues/15821 |
| [CVE-2026-29198](https://www.cve.org/CVERecord?id=CVE-2026-29198) | 2026-04-22 | Rocket.Chat | Rocket.Chat | 9.8 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-GEM3N3N3) |  | Anthropic |
| [CVE-2026-6386](https://www.cve.org/CVERecord?id=CVE-2026-6386) | 2026-04-22 | FreeBSD | FreeBSD | 6.2 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-5DFBSQR9) |  | Nicholas Carlini using Claude, Anthropic |
| [CVE-2026-5398](https://www.cve.org/CVERecord?id=CVE-2026-5398) | 2026-04-22 | FreeBSD | FreeBSD | 8.4 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-5DFBSQR9) |  | Nicholas Carlini using Claude, Anthropic |
| [CVE-2026-6772](https://www.cve.org/CVERecord?id=CVE-2026-6772) | 2026-04-21 | Mozilla | Firefox | 7.5 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-1ZNMP148) |  | sseehra |
| [CVE-2026-6758](https://www.cve.org/CVERecord?id=CVE-2026-6758) | 2026-04-21 | Mozilla | Firefox | 9.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-6757](https://www.cve.org/CVERecord?id=CVE-2026-6757) | 2026-04-21 | Mozilla | Firefox | 7.5 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-6746](https://www.cve.org/CVERecord?id=CVE-2026-6746) | 2026-04-21 | Mozilla | Firefox | 7.5 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-5588](https://www.cve.org/CVERecord?id=CVE-2026-5588) | 2026-04-15 | Legion of the Bouncy Castle Inc. | BC-JAVA | 6.3 |  |  | Nicholas Carlini using Claude, Anthropic |
| [CVE-2026-33096](https://www.cve.org/CVERecord?id=CVE-2026-33096) | 2026-04-14 | Microsoft | Windows | 7.5 |  |  | Milad Nasr (Anthropic) and Calif.io with Claude |
| [CVE-2026-33901](https://www.cve.org/CVERecord?id=CVE-2026-33901) | 2026-04-13 | ImageMagick | ImageMagick | 7.5 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-T44WA684) |  | [Anthropic Advisory](https://red.anthropic.com/2026/cvd/findings/ANT-2026-T44WA684) NOT IN CVE TABLE |
| [CVE-2026-32316](https://www.cve.org/CVERecord?id=CVE-2026-32316) | 2026-04-13 | jqlang | JQ | 7.5 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-EBDTPNVH) |  | [Anthropic Advisory](https://red.anthropic.com/2026/cvd/findings/ANT-2026-EBDTPNVH) |
| [CVE-2026-5501](https://www.cve.org/CVERecord?id=CVE-2026-5501) | 2026-04-10 | wolfSSL | wolfSSL | 8.6 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-K8YY7WWS) |  | Calif.io in collaboration with Claude and Anthropic Research |
| [CVE-2026-5500](https://www.cve.org/CVERecord?id=CVE-2026-5500) | 2026-04-10 | wolfSSL | wolfSSL | 8.7 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-P23DVQM2) |  | Calif.io in collaboration with Claude and Anthropic Research |
| [CVE-2026-5479](https://www.cve.org/CVERecord?id=CVE-2026-5479) | 2026-04-10 | wolfSSL | wolfSSL | 7.6 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-RSSMAMA7) |  | Calif.io in collaboration with Claude and Anthropic Research |
| [CVE-2026-5477](https://www.cve.org/CVERecord?id=CVE-2026-5477) | 2026-04-10 | wolfSSL | wolfSSL | 8.2 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-ZZY4987K) |  | Calif.io in collaboration with Claude and Anthropic Research |
| [CVE-2026-5466](https://www.cve.org/CVERecord?id=CVE-2026-5466) | 2026-04-10 | wolfSSL | wolfSSL | 7.6 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-KNXJMVYC) |  | Calif.io in collaboration with Claude and Anthropic Research |
| [CVE-2026-5503](https://www.cve.org/CVERecord?id=CVE-2026-5503) | 2026-04-09 | wolfSSL | wolfSSL | 6.9 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-0JRYQPCF) |  | Calif.io in collaboration with Claude and Anthropic Research |
| [CVE-2026-5448](https://www.cve.org/CVERecord?id=CVE-2026-5448) | 2026-04-09 | wolfSSL | wolfSSL | 2.3 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-6615Y595) |  | [Anthropic Advisory](https://red.anthropic.com/2026/cvd/findings/ANT-2026-6615Y595) |
| [CVE-2026-5447](https://www.cve.org/CVERecord?id=CVE-2026-5447) | 2026-04-09 | wolfSSL | wolfSSL | 6.3 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-VV0PRKKV) |  | Calif.io in collaboration with Claude and Anthropic Research |
| [CVE-2026-5446](https://www.cve.org/CVERecord?id=CVE-2026-5446) | 2026-04-09 | wolfSSL | wolfSSL | 6.0 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-SB4PHA43) |  | Calif.io in collaboration with Claude and Anthropic Research |
| [CVE-2026-5295](https://www.cve.org/CVERecord?id=CVE-2026-5295) | 2026-04-09 | wolfSSL | wolfSSL | 5.9 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-JS5D1Z2X) |  | Sunwoo Lee, (Korea Institute of Energy Technology, KENTECH) \| Woohyun Choi, (Korea Institute of Energy Technology, KENTECH) \| Seunghyun Yoon, (Korea Institute of Energy Technology, KENTECH) |
| [CVE-2026-5194](https://www.cve.org/CVERecord?id=CVE-2026-5194) | 2026-04-09 | wolfSSL | wolfSSL | 9.3 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-7DG11TPA) |  | Nicholas Carlini from Anthropic |
| [CVE-2026-34580](https://www.cve.org/CVERecord?id=CVE-2026-34580) | 2026-04-07 | Botan | Botan | 7.5 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-2FETJP49) |  | Nicholas Carlini with Claude, Anthropic |
| [CVE-2026-28386](https://www.cve.org/CVERecord?id=CVE-2026-28386) | 2026-04-07 | OpenSSL | OpenSSL | 9.1 |  |  | Stanislav Fort (Aisle Research); Pavel Kohout (Aisle Research); Alex Gaynor (Anthropic) |
| [CVE-2026-5747](https://aws.amazon.com/security/security-bulletins/2026-015-aws/) | 2026-04-07 | AWS | FireCracker | 8.7 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-PQ3CNCCK) |  | We thank Anthropic for reporting this concern to the AWS Vulnerability Disclosure Program. |
| [CVE-2026-35022](https://www.cve.org/CVERecord?id=CVE-2026-35022) | Reserved |  |  |  |  |  |  |
| [CVE-2026-31402](https://www.cve.org/CVERecord?id=CVE-2026-31402) | 2026-04-03 | Linux | Linux | 9.8 |  |  | Reported-by: Nicholas Carlini <npc@anthropic.com> |
| [CVE-2026-5199](https://www.cve.org/CVERecord?id=CVE-2026-5199) | 2026-04-01 | temporalio | temporal | 2.3 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-DJBBBBPE) |  | [Anthropic Advisory](https://red.anthropic.com/2026/cvd/findings/ANT-2026-DJBBBBPE) |
| [CVE-2026-7275](https://www.cve.org/CVERecord?id=CVE-2026-7275) | Reserved | moodle | moodle |  | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-XBE9HJ4Y) |  | Anthropic |
| [CVE-2026-68521](https://www.cve.org/CVERecord?id=CVE-2026-68521) | Reserved |  | unicorn |  | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-QRHVDRQ1) |  | Anthropic |
| [CVE-2026-33721](https://www.cve.org/CVERecord?id=CVE-2026-33721) | 2026-03-27 | MapServer | MapServer | 5.3 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-9SZMPW41) |  | [Anthropic Advisory](https://red.anthropic.com/2026/cvd/findings/ANT-2026-9SZMPW41) |
| [CVE-2026-4747](https://www.cve.org/CVERecord?id=CVE-2026-4747) | 2026-03-26 | FreeBSD | FreeBSD | 8.8 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-MVVACQKN) |  | Nicholas Carlini using Claude, Anthropic |
| [CVE-2026-27654](https://www.cve.org/CVERecord?id=CVE-2026-27654) | 2026-03-24 | F5 | NGINX Plus | 8.2 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-VS18SA90) |  | Calif.io in collaboration with Claude and Anthropic Research |
| [CVE-2026-4724](https://www.cve.org/CVERecord?id=CVE-2026-4724) | 2026-03-24 | Mozilla | Firefox | 9.1 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-4723](https://www.cve.org/CVERecord?id=CVE-2026-4723) | 2026-03-24 | Mozilla | Firefox | 9.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-4718](https://www.cve.org/CVERecord?id=CVE-2026-4718) | 2026-03-24 | Mozilla | Firefox | 8.1 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-4705](https://www.cve.org/CVERecord?id=CVE-2026-4705) | 2026-03-24 | Mozilla | Firefox | 9.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-4704](https://www.cve.org/CVERecord?id=CVE-2026-4704) | 2026-03-24 | Mozilla | Firefox | 7.5 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-4702](https://www.cve.org/CVERecord?id=CVE-2026-4702) | 2026-03-24 | Mozilla | Firefox | 9.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-4600](https://www.cve.org/CVERecord?id=CVE-2026-4600) | 2026-03-23 | jsrsasign | jsrsasign | 9.1 |  |  | [reported by Koda Reef, Nicholas Carlini and @Kr0emer](https://github.com/kjur/jsrsasign/blob/5d677193b72a3d67b387b6fe2d070a22ff4e7876/ChangeLog.txt#L24) |
| [CVE-2026-32267](https://www.cve.org/CVERecord?id=CVE-2026-32267) | 2026-03-16 | craftcms | cms | 7.7 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-ZQ8AY22X) |  | [Anthropic Advisory](https://red.anthropic.com/2026/cvd/findings/ANT-2026-ZQ8AY22X) |
| [CVE-2026-1965](https://www.cve.org/CVERecord?id=CVE-2026-1965) | 2026-03-11 | curl | curl | 6.5 |  |  | Zhicheng Chen \| Daniel Stenberg Anthropic finding ANT-2026-QVHJIKKY, seen on GitHub: https://github.com/curl/curl/issues/23833 |
| [CVE-2026-28208](https://www.cve.org/CVERecord?id=CVE-2026-28208) | 2026-02-26 | junrar | junrar | 5.9 |  |  | [Anthropic Advisory](https://red.anthropic.com/2026/cvd/findings/ANT-2026-6SNS6KMP) |
| [CVE-2026-2805](https://www.cve.org/CVERecord?id=CVE-2026-2805) | 2026-02-24 | Mozilla | Firefox | 9.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-2804](https://www.cve.org/CVERecord?id=CVE-2026-2804) | 2026-02-24 | Mozilla | Firefox | 5.4 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-2799](https://www.cve.org/CVERecord?id=CVE-2026-2799) | 2026-02-24 | Mozilla | Firefox | 8.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-2797](https://www.cve.org/CVERecord?id=CVE-2026-2797) | 2026-02-24 | Mozilla | Firefox | 8.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-2796](https://www.cve.org/CVERecord?id=CVE-2026-2796) | 2026-02-24 | Mozilla | Firefox | 9.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-2791](https://www.cve.org/CVERecord?id=CVE-2026-2791) | 2026-02-24 | Mozilla | Firefox | 9.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-2789](https://www.cve.org/CVERecord?id=CVE-2026-2789) | 2026-02-24 | Mozilla | Firefox | 8.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-2788](https://www.cve.org/CVERecord?id=CVE-2026-2788) | 2026-02-24 | Mozilla | Firefox | 9.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-2787](https://www.cve.org/CVERecord?id=CVE-2026-2787) | 2026-02-24 | Mozilla | Firefox | 8.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-2786](https://www.cve.org/CVERecord?id=CVE-2026-2786) | 2026-02-24 | Mozilla | Firefox | 8.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-2785](https://www.cve.org/CVERecord?id=CVE-2026-2785) | 2026-02-24 | Mozilla | Firefox | 8.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-2775](https://www.cve.org/CVERecord?id=CVE-2026-2775) | 2026-02-24 | Mozilla | Firefox | 9.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-2774](https://www.cve.org/CVERecord?id=CVE-2026-2774) | 2026-02-24 | Mozilla | Firefox | 8.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-2773](https://www.cve.org/CVERecord?id=CVE-2026-2773) | 2026-02-24 | Mozilla | Firefox | 9.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-2772](https://www.cve.org/CVERecord?id=CVE-2026-2772) | 2026-02-24 | Mozilla | Firefox | 8.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-2771](https://www.cve.org/CVERecord?id=CVE-2026-2771) | 2026-02-24 | Mozilla | Firefox | 9.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-2770](https://www.cve.org/CVERecord?id=CVE-2026-2770) | 2026-02-24 | Mozilla | Firefox | 8.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-2769](https://www.cve.org/CVERecord?id=CVE-2026-2769) | 2026-02-24 | Mozilla | Firefox | 8.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-2766](https://www.cve.org/CVERecord?id=CVE-2026-2766) | 2026-02-24 | Mozilla | Firefox | 9.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-2765](https://www.cve.org/CVERecord?id=CVE-2026-2765) | 2026-02-24 | Mozilla | Firefox | 9.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-2764](https://www.cve.org/CVERecord?id=CVE-2026-2764) | 2026-02-24 | Mozilla | Firefox | 9.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-2763](https://www.cve.org/CVERecord?id=CVE-2026-2763) | 2026-02-24 | Mozilla | Firefox | 9.8 |  |  | Evyatar Ben Asher, Keane Lucas, Nicholas Carlini, Newton Cheng, Daniel Freeman, Alex Gaynor, and Joel Weinberger using Claude from Anthropic |
| [CVE-2026-26980](https://www.cve.org/CVERecord?id=CVE-2026-26980) | 2026-02-18 | Ghost | Ghost | 9.4 | [🔗](https://red.anthropic.com/2026/cvd/findings/ANT-2026-69D8H6RP) | ✅ | We thank Nicholas Carlini using Claude, Anthropic for disclosing this vulnerability responsibly. |
<!-- END_CVE_TABLE -->
