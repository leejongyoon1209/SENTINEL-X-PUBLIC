# Dataset v2 수집·검증 코드

이 폴더는 보호 환경에서 수집한 서비스 이벤트를 고정 FeatureSpec의 시계열 입력으로 준비하고, 수집 완전성·무결성·적격성을 확인하는 도구를 담습니다. 봉인된 원본, 비밀 키, 실제 run 산출물은 제출 사본에 포함하지 않았습니다.

## 확인할 코드

- `src/`: 명령행 도구와 Python 패키지
- `tests/`: 입력 검증, 마스크·Source 상태, 무결성 검사 단위 테스트
- Dataset v2 Source·FeatureSpec 기준은 [동결된 수집 계약](../../../docs/research/v2/dataset-v2-contract-frozen.md)과 [Source 계약](../../../docs/research/v2/telemetry-contract-v2-frozen.md)을 참고하세요.

이 저장소만으로 공식 수집을 다시 수행할 수는 없습니다. 공식 NORMAL 5/5 결과는 별도 보호 저장소의 봉인·복구·적격 영수증을 근거로 하며, 수집용 인증 자료와 원본 데이터는 공개 코드에서 제외했습니다.
