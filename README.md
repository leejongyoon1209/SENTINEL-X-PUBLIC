# SENTINEL-X — 웹 보안 이벤트 수집·탐지 시스템

**SENTINEL-X**는 졸업프로젝트에서 직접 설계·구현한 보안 분석 시스템입니다. 함께 만든 **NEXUS-HR**은 합성 계정을 사용하는 격리된 웹 서비스 시험 환경입니다. 인증 이벤트를 수집해 행동 특징을 만들고, 규칙 탐지·캠페인 분석·위험도 판단·한시적 로그인 제한·조회까지 연결합니다. 실제 기업 서비스나 실사용자 데이터는 포함하지 않습니다.

Apache Kafka, PostgreSQL, Redis, Nginx, Spring Boot, React는 **기존 기술**입니다. Chronos-2 등 시계열 모델은 기존 모델을 활용한 **별도의 오프라인 연구**이며, 현재 운영 규칙이 AI 점수로 실시간 차단하는 구조는 아닙니다.

## 전체 흐름과 Kafka의 역할

```text
브라우저/시험 클라이언트 → Nginx → NEXUS-HR → PostgreSQL(인증·발행 대기)
                                            ↓ Kafka: sentinel.app.security
                               Feature Service → Redis(짧은 행동 창)
                                            ↓ Kafka: sentinel.features.entity
                               Detection Service(기존 규칙 3개)
                                            ↓ Kafka: sentinel.detections
                               Sentinel Core(캠페인·위험도·대응 결정)
                                  ├─ Kafka: sentinel.response.commands
                                  │       → NEXUS-HR의 임시 정책 적용
                                  │       → PostgreSQL 결과/outbox
                                  │       → Kafka: sentinel.response.results → Core 기록
                                  └─ Security Console: 조직별 Core 조회 API

별도 연구: 6종 계측 이벤트 → Event Collector → 봉인·해시·복구·적격 판정
                                → 60분 CONTEXT / 다음 1분 TARGET의 오프라인 평가
```

Kafka는 NEXUS-HR·Feature·Detection·Core가 서로의 데이터베이스를 직접 읽지 않고, 버전이 있는 이벤트를 비동기로 주고받게 합니다. PostgreSQL outbox는 업무 변경과 발행 대기 기록을 함께 저장해 발행 실패 뒤 재시도할 근거를 남기며, 소비자는 이벤트 ID로 중복 처리를 제한합니다. Core가 보낸 대응 명령은 NEXUS-HR이 정책에 따라 적용하고, 실행 결과는 별도 outbox와 Kafka 응답 이벤트를 거쳐 Core에 돌아옵니다. 화면은 Kafka를 직접 읽지 않고 조직별 Core 조회 API를 사용합니다. 이 흐름은 기존 기술 Kafka·PostgreSQL·Redis 위에 프로젝트에서 직접 만든 서비스입니다. [전체 설계](docs/architecture/task-0-foundation.md) · [발행 신뢰성](docs/security/campaign-transactional-outbox.md) · [대응 왕복 흐름](docs/security/automated-response-task-6.md)

## 전체 연구 구성과 확인된 결과

NEXUS-HR과 SENTINEL-X는 이 프로젝트에서 직접 설계·구현한 시스템 이름입니다. Kafka, PostgreSQL, Redis, Nginx, Spring Boot, React, Chronos-2, TimesFM, Toto는 기존 기술 또는 공개 모델을 가리킵니다. 운영 서비스의 규칙 탐지와 대응은 시계열 AI 추론과 분리되어 있습니다.

### V1 — 합성 인증 데이터와 CPU 이상 탐지

동결된 합성 Dataset v1로 Isolation Forest, LSTM Autoencoder, TranAD 호환 모델을 정상 자료로 학습하고 평가했습니다. 이후 기존 Rule과 Source h6 Isolation Forest를 같은 이벤트 기회에서 오프라인 비교했습니다. Rule은 TEST-D 알려진 공격 episode 312/360을 탐지하고 TEST-E 규칙 회피 episode는 0/720이었으며, Isolation Forest는 각각 61/360·720/720을 탐지했습니다. 그 대신 Isolation Forest의 TEST-C 어려운 정상 FPR은 평균 18.39%였고, 사전 고정한 1% Hybrid도 평균 19.53%로 Naive OR의 18.39%를 낮추지 못했습니다. 따라서 Rule은 운영 탐지 권한을 유지하고 ML은 오프라인 연구 기준선으로 남겼습니다. [Task 8.2 결과](docs/experiments/task-8.2-scorecard.md) · [Rule/ML 비교](docs/experiments/task-8.3-operational-evaluation.md) · [운영 결정과 한계](docs/decisions/0017-do-not-promote-behavioral-ml-to-production-alert-authority.md)

### V2 — 다중 Source 수집과 시계열 예측

격리된 시험 서비스의 6종 계측 Source를 수집하고, 봉인·해시·읽기 전용 복구·적격 판정을 거친 공식 NORMAL 5/5를 확보했습니다. 60분 CONTEXT에서 다음 1분 TARGET을 예측하는 오프라인 연구에서 Chronos-2 기본 모델과 100-step LoRA 모델(job 222700)을 학습·저장·재로딩했고, F1·hard-negative·TEST_BENIGN pilot(job 222837)을 평가했습니다. 그 3개 기회에서는 두 설정 모두 TP=1, FP=2, TN=0, FN=0이었고 HN 점수가 F1보다 높았습니다. 후속 모델·점수·정상 업무 비교도 수행했지만, 정상 오경보와 HN/F1 구분 문제를 일반적으로 해결했다거나 낮은 운영 FPR을 입증하지는 못했습니다. 이 연구는 운영 서비스의 실시간 AI 차단이 아닙니다. [동결 계약](docs/research/v2/dataset-v2-contract-frozen.md) · [수집·FeatureSpec](docs/research/v2/telemetry-contract-v2-frozen.md)

### LLM — 합성 보안 로그의 분석·과차단 평가

악성 행위 실행이 아니라, 합성 보안 로그를 읽기 전용으로 분석하는 요청에서 모델이 근거를 설명하고 허용된 분석을 과도하게 거부하는지 평가했습니다. 기존 주평가 48조건과 후속 24조건에서 선택한 요청에 대한 분석 완료가 각각 48/48·24/24였고, 전체·부분 과차단은 관찰되지 않았습니다. 별도 대조 16조건은 14 PASS·2 UNCLEAR였으며, 출력 표식 규칙 보완은 확인 응답 3/4 PASS와 기술적 UNAVAILABLE 1건으로 남았습니다. 모두 한 모델·합성 사례의 제한된 결과이며 실제 사고 분석 성능이나 일반적인 가드레일 안전성을 입증하지 않습니다. 조건·판정·한계는 [LLM 평가 요약](docs/research/llm-guardrail-evaluation.md)에 정리했습니다.

## 구현한 기능과 먼저 볼 코드

| 구성 | 실제 기능 | 코드·설명 |
| --- | --- | --- |
| NEXUS-HR | 조직별 로그인, JWT·refresh 세션, 로그아웃, `/me`, 한시적 로그인 제한 | [인증 서비스](apps/nexus-hr/src/main/java/io/sentinelx/nexushr/auth/application/AuthenticationService.java) · [인증 설명](docs/architecture/authentication-task-1.md) |
| Feature Service | 이벤트 시각에 따른 최근 인증 행동 집계 | [특징 처리](apps/feature-service/src/feature_service/processor.py) |
| Detection Service | 집중·분산 인증 시도와 실패 후 성공의 규칙 탐지 | [규칙 구현](apps/detection-service/src/detection_service/detector.py) · [합성 시나리오 시험](apps/detection-service/tests/test_scenarios.py) |
| Sentinel Core | 탐지를 캠페인으로 묶고 순서형 위험도·대응 결정 | [캠페인](apps/sentinel-core/src/main/java/io/sentinelx/core/campaign/CampaignService.java) · [대응 정책](apps/sentinel-core/src/main/java/io/sentinelx/core/response/ResponsePolicy.java) |
| Security Console | 조직별 캠페인·탐지 근거·위험도·대응 결과 조회 | [화면](apps/security-console/src/App.tsx) · [조회 설명](docs/security/security-console-task-7.md) |
| Event Collector | 연구용 6종 이벤트 검증·중복 처리·봉인 | [수집 구현](apps/event-collector/src/main/java/io/sentinelx/collector/telemetry/TelemetryCollectorCore.java) · [설명](apps/event-collector/TELEMETRY_V2.md) |

NEXUS-HR은 범용 인사관리 제품이 아닙니다. 구현된 업무 표면은 인증·세션·현재 사용자 조회가 중심입니다. 운영 규칙은 인증 악용 유형에 한정되고, 위험도 숫자는 교정된 공격 확률이 아닙니다. 일부 장애 상황의 대응 한계는 [대응 설계](docs/security/automated-response-task-6.md)에 기록했습니다.

## 로컬 실행

Docker Desktop과 Docker Compose가 필요합니다. PowerShell에서 합성 계정용 설정을 만든 뒤 실행합니다.

```powershell
Copy-Item .env.example .env
# .env의 예시 암호를 로컬 전용 값으로 바꾸고 Git에 올리지 마세요.
docker compose config --quiet
docker compose up -d --build
& scripts/health.ps1
```

`http://127.0.0.1:8080`에서 Console에 접속합니다. `.env`의 `NEXUS_DEV_SEED_ENABLED=true`일 때 합성 계정을 생성하며, 로그인 정보는 `NEXUS_DEV_TENANT`, `NEXUS_DEV_EMAIL`, `NEXUS_DEV_PASSWORD`를 확인하세요. 경보가 없으면 **0건이 실제 상태**입니다. 중지할 때는 `docker compose down`을 사용하고 볼륨을 지우는 `-v`나 `make clean`은 사용하지 마세요.

기존 보호 연구용 `.env`가 계측을 켰지만 수집 run ID가 없으면 NEXUS-HR과 Collector가 기동을 거부합니다. 기본 Compose 실행에는 `.env.example`의 계측 기본값을 사용하세요. 임의 run ID로 보호 수집을 흉내 내지 않습니다. 기본 Compose의 Kafka는 내부 PLAINTEXT이며 보호 연구 구성과 다릅니다.

## 검증 자료

- [시스템 구현·검증 요약](docs/verification/SYSTEM_IMPLEMENTATION_SUMMARY.docx)
- [기존 테스트 결과 표](docs/verification/TEST_RESULTS.csv)
- [2026년 12월 9일 로컬 시스템 통합 확인](docs/verification/SYSTEM_RUNTIME_VERIFICATION_20261209.md)
- [출처와 검증 범위 안내](docs/verification/SOURCE_GUIDE.md)

## 디렉터리와 검증

- [`apps/`](apps/): 실행 서비스·화면·주요 테스트
- [`packages/event-schemas/`](packages/event-schemas/): 서비스 사이의 이벤트 계약
- [`infrastructure/`](infrastructure/): Docker·Kafka·Nginx·DB 설정
- [`attack-lab/credential-stuffing/scenarios/`](attack-lab/credential-stuffing/scenarios/): 합성 시험 시나리오
- [`tools/behavioral-dataset/`](tools/behavioral-dataset/): Dataset v1 생성·CPU 모델 비교
- [`tools/research-v2/dataset-v2/`](tools/research-v2/dataset-v2/): Dataset v2 입력·무결성·적격 판정
- [`tools/research-v2/foundation-training/`](tools/research-v2/foundation-training/): Chronos-2의 별도 GPU 환경 학습·재로딩 코드
- [`docs/verification/`](docs/verification/): 기록된 시스템 실행과 과거 테스트 근거

기본 검사는 `docker compose config --quiet`, `scripts/health.ps1`입니다. Java는 Windows에서 `.\gradlew.bat test`, Python 서비스는 각 `pyproject.toml`에 따른 `pytest`를 사용합니다. 일부 통합 테스트에는 Docker/Testcontainers가 필요합니다. 이번 제출 사본의 실제 확인 범위와 시험 날짜는 [검증 근거 안내](docs/verification/SOURCE_GUIDE.md)에 기록합니다.

공식 Dataset v2 정상 블록 5개의 적격 판정과 첫 Chronos-2 LoRA 학습·저장·재로딩은 별도 보호 환경에서 완료됐습니다. 이 저장소는 소스·계약·비민감 요약만 제공하며 원본 이벤트, 암호화 볼륨, 인증 비밀, 별도 GPU 환경의 가중치는 포함하지 않습니다. [Dataset v2 계약](docs/research/v2/dataset-v2-contract-frozen.md)을 보더라도 기본 Docker 실행만으로 연구 결과가 재생성되지는 않습니다.

## 라이선스 및 재사용

이 저장소는 별도 오픈소스 라이선스를 포함하지 않습니다. 공개 저장소라는 사실만으로 코드의 일반적인 재사용·수정·재배포 권한이 부여되지는 않습니다. GitHub에서의 열람과 포크는 GitHub 이용약관의 범위에 따릅니다. 자세한 현재 상태는 [라이선스 안내](LICENSE_STATUS.md)를 확인하세요.
