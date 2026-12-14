# 로컬 시스템 통합 확인 — 2026-12-09

## 실행 범위

2026년 12월 9일 제출 사본을 격리된 로컬 Compose 환경에서 확인했습니다. 이는 시스템 실행 기록이며 Dataset v2의 보호 수집이나 시계열 모델 평가가 아닙니다.

## 실제 확인 결과

- Compose 설정과 7개 서비스 이미지 빌드를 확인했습니다.
- NEXUS-HR, Event Collector, Sentinel Core, Feature Service, Detection Service, Security Console의 6개 건강 확인 경로가 HTTP 200을 반환했습니다.
- 입력은 기존 합성 [credential-stuffing 시험 시나리오](../../attack-lab/credential-stuffing/scenarios/concentrated-stuffing.yaml)입니다. 이벤트 36개를 `sentinel.app.security` Kafka 입력 토픽에 한 번 재생했습니다. 토픽 오프셋은 4에서 40으로 이동했고, 생산자는 종료 코드 0을 반환했습니다.
- 재생 전 활성 캠페인과 활성 대응은 각각 0건이었습니다. 처리 뒤 Core 조회에서 활성 캠페인 1건, 활성 대응 1건, 규칙 탐지 근거 25건, 위험도 60/HIGH, 임시 로그인 제한 명령 `APPLIED`, 조회 당시 상태 `ACTIVE`를 확인했습니다.

## 검증 범위와 한계

입력은 NEXUS-HR에 실패 로그인 HTTP 요청을 보내는 방식이 아니라 Kafka 입력 지점에 재생한 합성 이벤트였습니다. 서비스가 재생 이벤트를 처리해 위 결과를 만들었지만, 임시 제한 적용 뒤 새 로그인 요청이 실제로 거부되는 단계는 확인하지 않았습니다. 이 실행은 운영 규칙 경로의 통합 동작만 다루며, 시계열 AI의 실시간 탐지·대응이나 공식 Dataset v2 수집을 검증하지 않습니다.

이 기록은 기존 실행 메모와 검증 자료에 남은 시스템 관측을 요약합니다. 기존 테스트 집계와 혼합하지 않으며, 별도 테스트 표는 [TEST_RESULTS.csv](TEST_RESULTS.csv), 코드·자료 출처는 [SOURCE_GUIDE.md](SOURCE_GUIDE.md)를 참조하세요.
