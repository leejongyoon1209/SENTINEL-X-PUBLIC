# Chronos-2 오프라인 학습 코드

이 폴더에는 졸업프로젝트의 시계열 모델 입력 준비, 제한된 추가 학습, 결과 검증에 사용한 일반 코드가 있습니다. 학습은 별도 별도 GPU 환경 환경에서 수행했으며, 이 제출 사본에는 기관 계정, 서버 주소, 실행별 절대 경로, 입력 원본과 모델 가중치를 담지 않았습니다.

- `train_chronos.py`: 학습 루프와 체크포인트 저장
- `experiment.py`: 실험 설정 및 실행 연결
- `prepare_v1.py`, `prepare_gpu_bundle.py`: 입력과 실행 묶음 준비
- `verify_result.py`: 결과 형식 검증
- `gpu_resources.py`, `queue_boundary_check.py`, `cpu_boundary_check.py`: 자원·실행 경계 확인

이 폴더만으로 기존 GPU 서버 작업을 재생성할 수는 없습니다. 실제 완료 결과는 별도의 검증 기록으로 보고하며, 기본 Docker Compose 구성은 규칙 기반 운영 경로를 사용합니다.
