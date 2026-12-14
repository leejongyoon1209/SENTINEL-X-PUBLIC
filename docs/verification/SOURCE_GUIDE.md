# 구현·시험 근거 읽는 법

이 자료는 **현재 제출 사본의 코드**, **과거에 기록된 개별 테스트**, **기록된 로컬 시스템 실행 확인**을 구분합니다. 서로 다른 날짜의 성공을 한 번의 전체 시스템 시험으로 합치지 않습니다.

## 문서의 출처 번호

| 번호 | 확인할 자료 | 의미 |
| --- | --- | --- |
| [1] | [README](../../README.md), [초기 아키텍처](../architecture/task-0-foundation.md) | 자체 시스템과 기본 구성 |
| [2] | [Compose](../../docker-compose.yml), [DB 초기화](../../infrastructure/postgres/init-databases.sh), [Kafka 토픽](../../infrastructure/kafka/create-topics.sh) | 서비스·저장소·전달 연결 |
| [3] | [인증 설명](../architecture/authentication-task-1.md), [인증 코드](../../apps/nexus-hr/src/main/java/io/sentinelx/nexushr/auth/application/AuthenticationService.java) | NEXUS-HR 인증·세션 |
| [4] | [규칙 설명](../security/credential-stuffing-rule-detection.md), [탐지 코드](../../apps/detection-service/src/detection_service/detector.py), [위험도 코드](../../apps/sentinel-core/src/main/java/io/sentinelx/core/campaign/CampaignService.java), [대응 정책](../../apps/sentinel-core/src/main/java/io/sentinelx/core/response/ResponsePolicy.java) | 규칙·캠페인·대응의 구현 |
| [5] | [Collector 설명](../../apps/event-collector/TELEMETRY_V2.md), [Collector 코드](../../apps/event-collector/src/main/java/io/sentinelx/collector/telemetry/TelemetryCollectorCore.java) | 연구 수집의 중복·봉인 경계 |
| [6] | [로그인 제한](../../apps/nexus-hr/src/main/java/io/sentinelx/nexushr/response/RedisResponseEnforcement.java), [관련 통합 테스트](../../apps/nexus-hr/src/integrationTest/java/io/sentinelx/nexushr/ResponseEnforcementIntegrationTests.java) | 임시 정책 적용 검증 |
| [7] | [특징 처리](../../apps/feature-service/src/feature_service/processor.py), [탐지 처리](../../apps/detection-service/src/detection_service/detector.py) | Kafka 사이의 계산 단계 |
| [8] | [Console 화면](../../apps/security-console/src/App.tsx), [Core 조회 설명](../security/security-console-task-7.md) | 조회 UI·조직별 읽기 |
| [9] | [개별 테스트 표](TEST_RESULTS.csv) | 기존 15개 클래스·61개 테스트의 실행 날짜·수·원본 영수증 SHA-256 |
| [10] | [2026년 12월 9일 로컬 시스템 통합 확인](SYSTEM_RUNTIME_VERIFICATION_20261209.md) | Compose 건강 확인과 합성 이벤트의 실제 서비스 처리 결과 |
| [11] | [Dataset v2 동결 계약](../research/v2/dataset-v2-contract-frozen.md) | 별도 보호 수집의 판정 기준. 원본 영수증은 이 저장소에 넣지 않음 |
| [12] | [LLM 보안 로그 평가 요약](../research/llm-guardrail-evaluation.md) | 합성 로그 평가의 조건·결과·한계. 원본 응답은 포함하지 않음 |

## 날짜와 검증 범위

- **2026-10-08~11월의 과거 기록:** [TEST_RESULTS.csv](TEST_RESULTS.csv)에 있는 15개 테스트 클래스 합계 61개, 실패·오류 0건. 클래스별 시험 시각과 원본 XML의 SHA-256을 보존했습니다. XML 파일 자체는 빌드 산출물이어서 이 저장소에 넣지 않았습니다. 표의 `test_source`는 이 사본에서 열리는 상대 경로입니다.
- **2026-12-09 로컬 런타임 통합 확인:** Compose 설정, 7개 이미지 빌드, 6개 건강 경로의 HTTP 200을 확인했습니다. 이어 합성 인증 이벤트 36개를 Kafka 입력 토픽에 한 번 재생했으며, 기존 서비스가 캠페인·탐지 근거·위험도·임시 로그인 제한 결과를 생성했습니다. 세부 범위와 제한은 [시스템 통합 확인 기록](SYSTEM_RUNTIME_VERIFICATION_20261209.md)을 참조하세요. 이 실행은 과거 개별 테스트 합계와 별도입니다.
- **Dataset v2 공식 NORMAL 5/5:** 보호 환경에서 봉인·복구·적격 영수증으로 확인한 역사적 연구 결과입니다. 이 저장소에는 민감 원본·보호 키·가중치가 없어 기본 Compose 실행으로 재현되지 않습니다.
- **LLM 보안 로그 평가:** 합성 입력의 실행·재검토 기록을 비민감 결과와 해시로 요약했습니다. 단일 모델의 제한된 연구이며 실제 공격·운영 로그 평가가 아닙니다. 자세한 조건과 한계는 [LLM 평가 요약](../research/llm-guardrail-evaluation.md)을 참조합니다.

`receipt_in_this_repository=NO`는 테스트가 실패했다는 뜻이 아니라, 기존 XML 영수증 원본을 공개 제출 사본에 복사하지 않았다는 뜻입니다. 제출 사본의 현재 전체 테스트 통과를 과거 기록만으로 주장하지 않습니다.

저장소 루트의 [`SUBMISSION_SHA256SUMS.txt`](../../SUBMISSION_SHA256SUMS.txt)는 이 새 저장소의 초기 커밋에 포함된 Git 파일 내용(blob)의 SHA-256을 기록합니다. Windows의 `core.autocrlf` 설정은 체크아웃한 텍스트의 줄바꿈을 바꿀 수 있으므로, 텍스트 파일의 로컬 작업 폴더 바이트 해시와 다를 수 있습니다. 줄바꿈 변환이 없는 바이너리 파일은 기록 해시와 파일 해시가 일치합니다.
