# Public cryptographic vector results

Python 3.12.14 on macOS-27.2.1-arm64-arm-64bit.
hushbench 0.2.1, pydantic 2.14.4, hushfang 0.2.1, logmask 0.1.5, loggingredactor 0.0.7.

| Adapter | Exact / all | Canary visible / sensitive | Clean intact / clean | Setup or render errors | Dropped |
| --- | ---: | ---: | ---: | ---: | ---: |
| stdlib | 669/1630 | 961/961 | 669/669 | 0 | 0 |
| hushfang | 1630/1630 | 0/961 | 669/669 | 0 | 0 |
| hushfang-tokens | 1630/1630 | 0/961 | 669/669 | 0 | 0 |
| logmask | 821/1630 | 449/961 | 489/669 | 360 | 0 |
| loggingredactor | 685/1630 | 945/961 | 669/669 | 0 | 0 |

Errors and drops fail exact output and produce no observed leak. Read these columns together.

Each cell is the number of exact outputs divided by the number of events in that dataset.

| Dataset | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor |
| --- | ---: | ---: | ---: | ---: | ---: |
| aes-gcm | 310/626 | 626/626 | 626/626 | 626/626 | 310/626 |
| bip32 | 17/54 | 54/54 | 54/54 | 33/54 | 33/54 |
| bip39 | 288/864 | 864/864 | 864/864 | 108/864 | 288/864 |
| bitcoin | 54/86 | 86/86 | 86/86 | 54/86 | 54/86 |

The public-vector HTML and JSON in each Python CI artifact include actual output for every case. [CI reports](https://github.com/hushfang-dev/hushfang/actions/workflows/evaluation.yml) · [Source revisions and reproduction](SOURCES.md)
