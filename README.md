# DePIN Mobile Storage L1 (`depin-mobile-l1`)

스마트폰이나 모바일 기기의 유휴 저장공간을 묶어 분산 스토리지 네트워크로 만들 때 가장 큰 걸림돌은 **기기의 잦은 연결 끊김(Churn)** 입니다.  
`depin-mobile-l1`은 잠깐 연결이 끊겼다 돌아오는 모바일 환경에서 불필요한 재복제 트래픽을 줄이면서 파일을 제때 복원할 수 있도록 설계한 **가상 스웜(Virtual Swarm) 기반 L1 스토리지 프로토콜 순수 Rust 구현체**입니다.

- **핵심 아이디어 한 줄 요약**: 여유 구간에서는 복구를 유예해 일시 이탈을 기다리고(`Lazy Repair`), 꼭 복구해야 할 때만 살아 있는 부모 조각 **2개**로 새 조각을 합성하며(`F_p` 국소 선형 복구), 합의 상태는 스웜당 **148 B** 고정 헤더(`VirtualSwarmState`)로 압축합니다.
- **상태 압축**: 100개 슬롯 개별 레코드(`8,900 B`) 대신 48 B 멤버/데이터 KZG 루트를 담은 **148 B 고정 합의 헤더**로 합의 표현 크기를 **98.3%** 줄였습니다.
- **트래픽 절감 및 가용성**: 24시간 모바일 Churn 시뮬레이션(35% 시간당 이탈률, 시드 `42`)에서 **0.158 GiB**의 복구 읽기/쓰기 트래픽(3중 복제 비교 모델 대비 **약 96.7% 감소**)으로 **144 / 144 스텝** 파일 복원 가능 상태를 유지했습니다.
- **실행 및 검증 범위**: 인메모리 시뮬레이션에 그치지 않고 TCP P2P 통신, 디스크 WAL/스냅샷, P-256 기반 순수 Rust BFT 합의, 자율 에포크 루프, 실시간 웹 익스플로러까지 구현했으며 `cargo test --workspace` 기준 **16개 테스트 스위트 90개 테스트 전부 통과(0 failed)** 를 확인했습니다.

### 문서 및 결과 바로가기

- 상세 구현 명세서: [docs/implementation_spec.md](docs/implementation_spec.md)
- 로컬 데모 실행 가이드: [docs/demo-quickstart.md](docs/demo-quickstart.md)
- 24시간 Churn 시뮬레이션 원본 CSV: [results/churn_comparison.csv](results/churn_comparison.csv)
- 임계값(`T_repair`) 스윕 원본 CSV: [results/threshold_sweep.csv](results/threshold_sweep.csv)

### 목차

- [1. 문제 배경과 핵심 아이디어](#1-문제-배경과-핵심-아이디어)
- [2. 전체 시스템 아키텍처와 파일 수명주기](#2-전체-시스템-아키텍처와-파일-수명주기)
- [3. 핵심 메커니즘 상세 설명](#3-핵심-메커니즘-상세-설명)
- [4. 운영 중인 분산 스토리지(Storj, Walrus)와의 구조 비교](#4-운영-중인-분산-스토리지storj-walrus와의-구조-비교)
- [5. 성능 벤치마크, 시뮬레이션 및 테스트 검증](#5-성능-벤치마크-시뮬레이션-및-테스트-검증)
- [6. 워크스페이스 구조](#6-워크스페이스-구조)
- [7. 빠른 실행 가이드 (Quickstart)](#7-빠른-실행-가이드-quickstart)
- [8. 현재 구현의 한계 및 향후 과제](#8-현재-구현의-한계-및-향후-과제)

---

## 1. 문제 배경과 핵심 아이디어

기존 분산 스토리지는 데이터센터 서버처럼 높은 가동률과 고정된 네트워크를 전제로 설계됩니다. 반면 모바일 기기는 절전 모드 진입이나 Wi-Fi와 셀룰러 간 전환 때문에 짧은 시간 동안 연결이 끊겼다가 다시 켜지는 **일시 이탈(Transient Offline)** 이 매우 잦습니다. 노드 응답이 멈춘 순간만 보면 잠시 지하철에 들어가 끊긴 노드와 영구적으로 이탈한 노드를 즉시 구분할 수 없습니다.

이 때문에 스토리지 복구 정책은 두 가지 상충하는 위험 사이에 놓입니다.

- **이탈할 때마다 즉시 복구하는 경우**: 노드가 잠깐 꺼질 때마다 남은 노드에서 조각을 읽어 새 노드에 복사해야 합니다. 기기가 10~20분 뒤에 다시 온라인으로 돌아오면 그사이 쓴 네트워크 트래픽과 온체인 정산 비용은 그대로 낭비됩니다.
- **무작정 오래 기다리는 경우**: 기다리는 동안 다른 노드까지 연달아 오프라인이 되면 파일을 복원하는 데 필요한 최소 선형 독립 조각 수(Rank) 아래로 떨어져 제때 파일을 내려받지 못할 수 있습니다.

`depin-mobile-l1`은 이 트레이드오프를 다음 네 가지 메커니즘으로 풀어냅니다.

1. **가상 스웜 상태 압축 (`VirtualSwarmState`)**: L1 체인에는 개별 노드 슬롯(8,900 B)을 일일이 올리지 않고 멤버 루트, 데이터 루트, 공동 보상/담보 풀만 담은 **148 B 고정 헤더**만 커밋합니다.
2. **안전버퍼 기반 지연 복구 (`LazyRepairFsm`)**: 가용 조각 수가 발동 임계선(`T_repair`)보다 많을 때는 복구 트래픽을 전혀 발생시키지 않고 복귀를 기다립니다.
3. **부모 2조각 국소 선형 복구 (`F_p`)**: 임계선 아래로 내려가면 원본 전체를 재구성하지 않고, 살아 있는 부모 조각 2개만 선형 결합해 새 패리티 조각을 즉시 합성한 뒤 살아 있는 노드에 임시 보관(`custodian`)합니다.
4. **2단계 동형 지문 + KZG 검증 및 순수 Rust BFT**: 타원곡선 `G1` 덧셈만으로 `O(1)` 오염 조각을 탐지하고, 차순위 반장 자동 승계와 허위 보고 반박 슬래싱을 순수 Rust BFT(`> 2/3` 정족수)로 확정합니다.

---

## 2. 전체 시스템 아키텍처와 파일 수명주기

대용량 파일 바이트를 저장하고 복구하는 **Data Plane(오프체인 TCP P2P 가상 스웜)** 과, 멤버십/데이터 루트/출석/보상을 확정하는 **Control Plane(L1 상태 엔진 및 BFT 합의)** 을 분리했습니다. 파일 바이트는 스토리지 노드들 사이에서만 이동하며, L1 체인에는 작은 커밋먼트와 출석 비트맵만 올라갑니다.

### 2.1 전체 컴포넌트 구조 (Data Plane vs Control Plane)

```mermaid
flowchart TB
    subgraph Client["클라이언트 및 웹 익스플로러"]
        CLI["depin-cli / explorer_server.py"]
        ROUTE["Zero-Tx 결정론적 파일 라우팅<br/>Keccak256(file_id || epoch_seed) mod N"]
        CLI --> ROUTE
    end

    subgraph DataPlane["Data Plane: 오프체인 TCP P2P 가상 스웜"]
        direction LR
        ENC["F_p 파운틴 인코딩<br/>BLS12-381 Fr, k=30 -> n=100<br/>가변 스웜 10~128 지원"]
        SWARM["가상 스웜 슬롯 분산<br/>StoreShard / FetchShard / StoreManifest"]
        FSM["Lazy Repair FSM<br/>여유 구간(> T_repair) 복구 대기<br/>임계선 이하(<= T_repair) 복구 발동"]
        LOCAL["국소 선형 복구 및 동형 검증<br/>S_new = S_A + beta * S_B mod p<br/>verify_homomorphic_repair O(1)"]
        CUST["생존 노드 임시 보관(custodian)<br/>generation 가드 좀비 덮어쓰기 차단<br/>대기 풀 충원 시 HandoffShard 인계"]

        ENC --> SWARM --> FSM --> LOCAL --> CUST
    end

    subgraph ControlPlane["Control Plane: L1 상태 엔진 및 순수 Rust BFT"]
        direction TB
        COORD["자율 에포크 및 반장 승계<br/>0번 -> 1번 -> 2번 온라인 순번 승계<br/>Ping/Pong P-256 하트비트 영수증"]
        TX["SubmitSwarmCheckpoint / RegisterObject<br/>VirtualSwarmState 148 B 고정 헤더<br/>48 B member_verkle_root + 48 B active_blobs_root<br/>uptime_bitmap + VRF 표본 및 복구 감사"]
        FAULT["지연 슬래싱 및 반박 증명<br/>유예기간 초과 시 standby_pool 충원<br/>SubmitHeartbeatFaultProof 슬래싱"]
        BFT["순수 Rust BFT 합의 및 영속화<br/>Prevote -> Precommit (> 2/3 정족수)<br/>blocks.jsonl WAL 및 l1_snapshot.json"]

        COORD --> TX --> BFT
        FAULT --> TX
    end

    ROUTE -->|"대상 swarm_id 결정"| ENC
    CLI -->|"RegisterObject (object_root, bounty)"| TX
    CUST -->|"체크포인트 주기 보고"| COORD
    SWARM -.->|"P2P FetchShard 병렬 수집 및 가우스-조르당 복원"| CLI
```

### 2.2 파일 수명주기 및 자율 장애 복구 흐름

```mermaid
sequenceDiagram
    autonumber
    actor User as 클라이언트
    participant P2P as 가상 스웜 노드 (TCP P2P)
    participant Agg as 반장 / 승계 노드
    participant L1 as L1 검증자 (BFT)

    User->>L1: GET /status (epoch_seed, swarm_count 조회)
    User->>P2P: StoreShard + StoreManifest (F_p 조각 분산 전송)
    User->>L1: RegisterObject (swarm_id, object_id, object_root, bounty)
    L1-->>User: BFT Prevote / Precommit (> 2/3) 블록 확정

    Note over P2P: 일부 노드 오프라인 이탈 (A(t) > T_repair 구간은 복구 대기)
    Note over P2P: 가용 조각 <= T_repair 도달 및 기존 0번 반장 부재
    Agg->>P2P: 차순위 온라인 슬롯 반장 승계 및 Ping/Pong 하트비트 수집
    Agg->>P2P: 생존 피어 FetchShard (부모 2개) -> S_A + beta * S_B 합성 및 동형 검증
    Agg->>P2P: 생존 custodian 노드에 StoreShard (generation + 1) 임시 저장
    Agg->>L1: SubmitSwarmCheckpoint (uptime_bitmap, new_blobs_root, VRF 표본 및 복구 감사)
    L1->>L1: KZG 검증, 5% 반장 보너스, 유예기간 만료 노드 슬래싱 및 standby_pool 교체
    Agg->>P2P: HandoffShard (교체 편입된 신규 노드로 임시 조각 P2P 인계)

    User->>P2P: FetchShard (선형 독립 k개 이상 병렬 수집)
    User->>User: F_p 가우스-조르당 소거 복원 및 SHA-256 원본 대조
```

---

## 3. 핵심 메커니즘 상세 설명

### 3.1 소수체(`F_p`) 파운틴 코딩과 선형 독립 Rank

- 구현 위치: [crates/2-verkle-fountain/src/fountain.rs](crates/2-verkle-fountain/src/fountain.rs)

원본 파일을 `BYTES_PER_SCALAR = 31` 바이트 단위로 분할해 `BLS12-381 Fr` 스칼라 원소(약 `2^255` 크기)에 오버플로우 없이 패킹합니다. 비교 실험 기본 설정 기준으로 `k=30`개의 원본(Systematic) 조각과 임의의 비영(non-zero) 선형 결합 계수 벡터를 적용한 `n-k=70`개의 패리티 조각을 합쳐 총 `n=100`개 조각을 생성하며, 참여 노드 수에 따라 `10~128` 슬롯의 가변 스웜 크기도 지원합니다.

파일 복원 시에는 단순히 아무 조각이나 30개를 모은다고 풀리지 않습니다. 각 조각이 가진 계수 벡터 행렬의 유한체 가우스 소거법 랭크(`rank`)가 `rank >= k` 를 만족해야 `decode` 함수로 원본 바이트를 복원할 수 있으며, 복원 직후 SHA-256 해시를 `object_id` 와 대조해 최종 무결성을 확인합니다.

### 3.2 안전버퍼 기반 지연 복구와 3단계 이탈 대응

- 구현 위치: [crates/3-swarm-protocol/src/lazy_repair_fsm.rs](crates/3-swarm-protocol/src/lazy_repair_fsm.rs), [crates/1-l1-state-engine/src/executor.rs](crates/1-l1-state-engine/src/executor.rs), [crates/4-node-network/src/storage_daemon.rs](crates/4-node-network/src/storage_daemon.rs)

노드가 오프라인이 되었다고 즉시 외부 노드를 데려오지 않고 다음 3단계로 대응합니다.

1. **1단계: 안전버퍼 여유 구간 (`A(t) > T_repair`) 대기**: 가용 조각 수가 발동 임계선(100슬롯 실험 기준 `T_repair=45`)보다 많으면 아무 복구 트래픽도 만들지 않습니다. 일시 이탈 노드가 복귀하면 기존 조각을 그대로 써서 복구 비용 0으로 복귀합니다.
2. **2단계: 임계선 도달 (`A(t) <= T_repair`) 및 내부 대리 보관 (`custodian`)**:
   - 가용 조각이 임계선 이하로 떨어지면 먼저 현재 가용 조각의 `online_rank >= k` 여부를 확인합니다.
   - 조건을 통과하면 목표치(`T_target=60`)까지 부족한 조각을 생성해 살아 있는 온라인 노드들에게 `custodian_slot` 자격으로 임시 분담 보관시킵니다. 발동선(`45`)과 목표선(`60`)을 분리해 복구 직후 몇 대가 더 꺼져도 곧바로 재복구 루프에 빠지지 않도록 히스테리시스 여유를 둡니다.
   - 복구된 슬롯은 세대 번호(`generation`)가 1 증가합니다. 오프라인에서 뒤늦게 깨어난 옛 노드가 구 세대 번호로 복귀를 시도해도 디스크와 FSM 단에서 무시해 새로 만든 조각을 덮어쓰는 좀비 덮어쓰기를 막습니다.
3. **3단계: 유예기간 만료 후 정식 교체**:
   - 체크포인트마다 결석(`uptime_bitmap` 비트 `0`)이 기록되면 `consecutive_offline_epochs` 가 누적됩니다.
   - 유예기간(`grace_period_epochs`, 기본 `4` 에포크 = 24시간)을 초과하면 영구 이탈로 확정해 담보금을 슬래싱하고 L1의 `standby_pool` 첫 번째 노드를 해당 슬롯에 정식 편입해 `member_verkle_root` 를 갱신합니다.
   - 스토리지 노드의 자율 에포크 루프는 로스터 변경을 감지해 `HandoffShard` P2P 메시지로 `custodian` 임시 보관 조각을 신규 노드에게 인계한 뒤 임시 보관본을 정리합니다.

### 3.3 부모 2조각 국소 선형 복구와 2단계 동형 검증

- 구현 위치: [crates/2-verkle-fountain/src/verkle_kzg.rs](crates/2-verkle-fountain/src/verkle_kzg.rs), [crates/2-verkle-fountain/src/pollution_guard.rs](crates/2-verkle-fountain/src/pollution_guard.rs)

기존 Reed-Solomon 방식은 조각 1개만 복구하려고 해도 최소 `k`개 조각을 내려받아 원본을 복원한 뒤 다시 인코딩해야 합니다. 본 프로젝트는 인코딩과 암호학 커밋먼트를 모두 같은 스칼라 필드(`F_p`)에 맞춰 **국소 선형 결합 복구 (`repair_local_field`)** 를 구현했습니다. 살아 있는 부모 조각 `A`, `B` 단 두 개만 읽어 계수 벡터와 심볼 벡터에 아래 연산을 동일하게 적용합니다.

$$
S_{\mathrm{new}} = S_A + \beta S_B \pmod p
$$

단, 국소 선형 복구로 만든 새 조각은 이미 남아 있는 독립 정보의 선형 재조합이므로 이미 사라진 Rank를 새로 만들어 내지는 못하며, 다음 이탈에 대비해 surviving 정보를 다른 위치에 추가로 분산 보관해 여유분을 확보하는 역할을 합니다.

복구 과정의 데이터 변조를 막기 위해 **2단계 선형 동형 지문 + KZG 벡터 커밋먼트**를 결합했습니다.

1. 각 조각의 심볼 벡터를 파일별 평가점 `r`에서 호너법으로 평가해 조각당 **32 B 선형 동형 지문** `fp(S)`를 계산합니다.
2. 지문 벡터를 뉴턴 보간과 BLS12-381 MSM으로 커밋해 하나의 **48 B KZG 루트**로 압축합니다. 검증자는 지문 전체(100슬롯 기준 `3,200 B`)를 받지 않고도 48 B 루트와 오프닝 증명만으로 `O(1)` 페어링 검증을 수행합니다.
3. 대수적 선형 동형성에 의해 아래 두 등식이 성립하므로, 복구 중 변조되거나 오염된 조각은 타원곡선 `G1` 점 덧셈(`verify_homomorphic_repair`)만으로 즉시 차단됩니다.

$$
\mathrm{fp}(S_{\mathrm{new}}) = \mathrm{fp}(S_A) + \beta \mathrm{fp}(S_B)
$$

$$
\mathrm{Commit}(\mathrm{fp}(S_{\mathrm{new}})) = \mathrm{Commit}(\mathrm{fp}(S_A)) + \beta \cdot \mathrm{Commit}(\mathrm{fp}(S_B))
$$

또한 한 스웜이 여러 파일을 보관할 때는 `RegisterObject` 시 파일별 KZG 루트에 가중치(`object_weight`)를 곱해 `combine_commitments` 로 합산하므로 온체인 데이터 루트(`active_blobs_root`) 크기는 파일 개수와 무관하게 **48 B**로 고정됩니다.

### 3.4 가상 스웜 상태 압축, 자율 승계 및 순수 Rust BFT

- 구현 위치: [crates/1-l1-state-engine/src/state_db.rs](crates/1-l1-state-engine/src/state_db.rs), [crates/1-l1-state-engine/src/shuffler.rs](crates/1-l1-state-engine/src/shuffler.rs), [crates/1-l1-state-engine/src/consensus.rs](crates/1-l1-state-engine/src/consensus.rs), [crates/4-node-network/src/l1_daemon.rs](crates/4-node-network/src/l1_daemon.rs)

- **148 B 고정 합의 헤더 (`VirtualSwarmState`)**: 100개 슬롯 각각에 89 B 레코드(`LegacySlotRecord`)를 두는 기준선(8,900 B) 대신 `swarm_id`, `member_verkle_root`(48 B), `active_blobs_root`(48 B), 공동 담보금, 보상금 풀, 마지막 정산 에포크, 적응형 스웜 파라미터만 담아 **148 B(98.3% 절감)** 로 압축했습니다. *(이는 온체인 합의 상태 표현 크기 비교이며, 실행기가 보관하는 로스터 목록, 계정 맵, 블록 로그 등의 디스크 저장 크기는 별도입니다.)*
- **VRF 다양성 편성과 Zero-Tx 파일 라우팅**: VRF 에포크 시드와 가동률 버킷을 바탕으로 동일 IP 서브넷 최대 2대, 동일 국가 최대 25대 제한(스웜 크기에 비례 조정)을 적용해 스웜들을 편성하고 약 10%를 `standby_pool`로 남깁니다. 클라이언트는 온체인 배정 트랜잭션 없이 `route_file_to_swarm` 해시 공식으로 담당 `swarm_id`를 결정론적으로 찾습니다.
- **반장 자동 승계와 출석 반박 슬래싱**: 에포크 종료 시 0번 슬롯부터 온라인 최우선 순번이 반장을 맡아(오프라인 시 1번, 2번 순으로 자동 승계) `SubmitSwarmCheckpoint`를 제출하고 에포크 보상의 5% 보너스를 받습니다. 만약 반장이 온라인 노드를 결석(`0`)으로 허위 보고하면, 해당 노드는 에포크 중 받아 둔 반장의 P-256 생존 확인 영수증(`signed_pong_receipt`)을 담아 `SubmitHeartbeatFaultProof`를 제출해 반장을 슬래싱하고 보상을 회수합니다.
- **순수 Rust BFT 및 WAL 복구**: P-256 `Prevote` / `Precommit` 서명이 투표력의 `> 2/3` 정족수(예: 검증자 4명 중 3명)에 도달하면 블록을 확정해 `blocks.jsonl` WAL에 기록합니다. 재시작한 검증자는 WAL 재생과 피어 `SyncBlocks` 요청으로 상태를 동기화합니다.

---

## 4. 운영 중인 분산 스토리지(Storj, Walrus)와의 구조 비교

공식 기술 문서에 기반해 현재 운영 중인 분산 스토리지 시스템과 복구 및 검증 구조를 비교하면 다음과 같습니다.

| 비교 대상 | 실제 서비스의 복구 및 검증 방식 | 제안 설계의 특징과 적용 조건 |
| --- | --- | --- |
| **Storj** (S3 호환 분산 스토리지) | [Satellite](https://storj.dev/learn/concepts/satellite)가 조각 가용 수를 모니터링하고, [임계값](https://storj.dev/learn/concepts/file-repair)에 닿으면 복구 노드가 조각들을 내려받아 누락분을 재인코딩합니다. | **복구 1회당 읽기량 절감 여지.** 원본을 복원할 만큼 여러 조각을 내려받지 않고 살아 있는 부모 2조각만 읽어 새 조각을 생성합니다. Storj도 임계값을 사용하므로 핵심 차이는 복구 유예 여부보다 복구 시 읽는 양과 온체인 표본 검증 구조에 있습니다. |
| **Walrus** (Sui 기반 분산 스토리지) | [RedStuff](https://docs.wal.app/docs/system-overview/red-stuff) 2D 코딩으로 다른 샤드에서 복구 심볼을 받아 특정 슬롯 조각을 재구성하며, 위원회가 Sui에 [가용성 인증서](https://docs.wal.app/docs/system-overview/core-concepts)를 기록합니다. | **특정 슬롯 비종속 유연성.** 충분한 Rank가 유지된다면 원래 슬롯의 정확한 바이트를 재구성할 필요 없이 가용한 두 조각의 새 선형 결합으로 여유분을 채울 수 있습니다. 단, 두 조각과 복구 심볼은 데이터 크기 정의가 다르므로 실제 와이어 전송량은 동일 조건에서 별도 측정이 필요합니다. |

---

## 5. 성능 벤치마크, 시뮬레이션 및 테스트 검증

### 5.1 암호학 및 온체인 BFT 마이크로 벤치마크

[docs/implementation_spec.md](docs/implementation_spec.md)에 기록된 릴리즈 빌드(`cargo run --release --bin node-benchmark`, 1 MB 페이로드, `k=30, n=100`) 기준 실측 수치입니다.

| 영역 | 측정 항목 | 실측 수치 |
| --- | --- | ---: |
| `2-verkle-fountain` | `F_p` 파운틴 인코딩 (`k=30, n=100`) | `63.856 ms` |
| `2-verkle-fountain` | 2단계 선형 지문 + 48 B KZG 루트 생성 | `6.045 ms` |
| `2-verkle-fountain` | 로컬 `F_p` 선형 결합 복구 (1조각) | `0.021 ms` |
| `2-verkle-fountain` | `O(1)` 타원곡선 동형 오염 조각 검증 | `3.619 ms` |
| `2-verkle-fountain` | 가우스-조르당 디코딩 (30조각) | `24.002 ms` |
| `1-l1-state-engine` | 스웜 고정 합의 헤더 크기 (100슬롯 기준) | `148 B` (`8,900 B` 대비 **98.3% 절감**) |
| `1-l1-state-engine` | 체크포인트 + 복구 감사 + 3/4 BFT 블록 확정 | `9.224 ms` |

### 5.2 24시간 모바일 Churn 시뮬레이션 및 임계값 스윕

- 원시 데이터: [results/churn_comparison.csv](results/churn_comparison.csv), [results/threshold_sweep.csv](results/threshold_sweep.csv)
- 실험 조건: 원본 100 MB, 24시간(10분 단위 144스텝), 이탈 시 90% 확률로 10~20분 뒤 복귀, `T_repair=45`, `target=60`, 단일 시드 `42`
- 해석상 주의점: 아래 표의 `storj_rs_proxy`와 `walrus_2d_proxy`는 가용 조각이 `n=100` 아래로 떨어지면 즉시 복구하는 시뮬레이터 비교 모델이며, 4장에서 비교한 실제 운영 서비스의 전체 정책과는 다릅니다. 3중 복제 모델의 초기 저장량은 `300 MB`, 제안 모델과 RS/2D 비교 모델의 초기 저장량은 약 `333 MB`입니다.

| 시간당 이탈률 | 3중 복제 모델 (`swarm_replication_proxy`) | RS 비교 모델 (`storj_rs_proxy`) | 2D 비교 모델 (`walrus_2d_proxy`) | 제안 모델 (`proposed_fp_lazy`) | 제안 모델 가용 스텝 |
| :---: | ---: | ---: | ---: | ---: | :---: |
| **5%** | 0.559 GiB (3 tx) | 12.318 GiB (128 tx) | 4.371 GiB (128 tx) | **0.000 GiB (4 tx)** | 144 / 144 |
| **15%** | 1.304 GiB (7 tx) | 37.629 GiB (391 tx) | 13.352 GiB (391 tx) | **0.000 GiB (4 tx)** | 144 / 144 |
| **25%** | 3.539 GiB (19 tx) | 63.805 GiB (663 tx) | 22.640 GiB (663 tx) | **0.000 GiB (4 tx)** | 144 / 144 |
| **35%** | 4.843 GiB (26 tx) | 95.371 GiB (991 tx) | 33.841 GiB (991 tx) | **0.158 GiB (4 tx, 3중 복제 대비 -96.7%)** | 144 / 144 |
| **55%** | 11.548 GiB (62 tx) | 172.360 GiB (1,791 tx) | 61.160 GiB (1,791 tx) | **0.633 GiB (4 tx)** | 144 / 144 |

- **고이탈 조건 가용성 비교**: 55% 이탈률에서 3중 복제 모델은 `142 / 144` 스텝만 복원 가능했지만, 제안 모델은 전 구간 `144 / 144` 스텝 복원 가능 상태를 유지했습니다.
- **트래픽 절감 요인 분해**: 지연 복구(`LazyRepairFsm`)는 복구 시작 빈도와 보충량을 줄이고, 2조각 국소 선형 결합(`repair_local_field`)은 새 조각 1개를 만들 때 읽는 양을 줄입니다.
- **임계값(`T_repair`) 스윕 (`results/threshold_sweep.csv`)**: 25% 이탈률, 시드 `42` 조건에서 `T_repair`를 `35`, `40`, `45`, `50`, `55`로 변화시켰을 때 전 구간 `144 / 144` 스텝 생존을 유지했으며, `35 / 40 / 45`에서는 트래픽 `0.000 GiB`, `50`에서는 `0.093 GiB`, `55`에서는 `0.065 GiB`가 발생했습니다.

### 5.3 전체 워크스페이스 테스트 검증

`cargo test --workspace` 실행 기준 **총 16개 테스트 스위트 90개 테스트 전부 통과(0 failed)** 를 확인했습니다. 단위 테스트 외에 아래 통합 및 분산 E2E 테스트가 포함되어 있습니다.

- [crates/4-node-network/tests/network_e2e.rs](crates/4-node-network/tests/network_e2e.rs): 실제 TCP 소켓 기반 BFT 확정, 6개 슬롯 이탈 후 차순위 승계/지연 복구, `HandoffShard` 이관, 다중 파일 등록 및 다운로드 검증
- [crates/4-node-network/tests/autonomous_e2e.rs](crates/4-node-network/tests/autonomous_e2e.rs): 스토리지 노드 자율 에포크 루프의 하트비트, 복구, 체크포인트 자동 제출 검증
- [crates/4-node-network/tests/multi_host_e2e.rs](crates/4-node-network/tests/multi_host_e2e.rs): 정적 `cluster_map` 없이 `--auto-register` 기반 다중 노드 디스커버리 검증
- [crates/4-node-network/tests/validator_sync_e2e.rs](crates/4-node-network/tests/validator_sync_e2e.rs): 검증자 재시작 WAL 재생, 피어 `SyncBlocks` 동기화, 클라이언트 RPC 폴백 검증
- [bin/node-benchmark/tests/integration.rs](bin/node-benchmark/tests/integration.rs): 좀비 세대 번호 덮어쓰기 차단, 변조 루트 거부 및 허위 반장 슬래싱, 유예기간 초과 지연 슬래싱 검증

---

## 6. 워크스페이스 구조

```text
depin-mobile-l1/
 +-- Cargo.toml                  # Rust workspace 및 공통 암호학/비동기 의존성
 +-- rust-toolchain.toml         # Rust 1.97.0 (edition 2021)
 +-- crates/
 |    +-- 1-l1-state-engine/     # VirtualSwarmState(148 B), VRF 셔플러 및 라우팅, 실행기, BFT 합의
 |    +-- 2-verkle-fountain/     # BLS12-381 Fr 파운틴 코딩, 국소 선형 복구, 2단계 지문 + KZG, 오염 탐지
 |    +-- 3-swarm-protocol/      # LazyRepairFsm, 체크포인트 조립기, 24h 이산 사건 Churn 시뮬레이터
 |    +-- 4-node-network/        # TCP P2P 바이너리 프레임, 디스크 스냅샷/WAL, L1 및 스토리지 데몬, CLI 클라이언트
 +-- bin/
 |    +-- depin-node/            # 독립 OS 데몬 바이너리 (validator / storage 서브커맨드)
 |    +-- depin-cli/             # 클러스터 맵, 노드 등록, 업로드, 에포크 사이클, 인계, 다운로드 CLI
 |    +-- node-benchmark/        # 3개 코어 영역 마이크로 벤치마크, 스윕 CSV 생성 및 통합 테스트
 +-- scripts/
 |    +-- live_demo.sh           # 검증자 4대 + 스토리지 10대(10슬롯) 실 프로세스 장애/승계/복구 데모
 |    +-- check_validators.sh    # 검증자 RPC(/health, /status) 높이 및 해시 일치 검사 스크립트
 |    +-- explorer_server.py     # 실시간 L1 블록 및 가상 스웜 상태 조회 / 파일 업다운로드 웹 익스플로러
 +-- results/                    # churn_comparison.csv, threshold_sweep.csv
 +-- docs/                       # implementation_spec.md, demo-quickstart.md
```

---

## 7. 빠른 실행 가이드 (Quickstart)

### 사전 요구사항

- Rust toolchain `1.97.0` ([rust-toolchain.toml](rust-toolchain.toml) 기준 `rustup` 자동 적용 가능)
- 일반 유틸리티: `bash`, `curl`, `jq`, `shasum`, `python3` (웹 익스플로러 실행용, 표준 라이브러리만 사용)

### 7.1 전체 테스트 및 벤치마크 실행

```bash
# 전체 워크스페이스 단위, 통합, TCP 네트워크 E2E 테스트 실행 (16 suites, 90 tests)
cargo test --workspace

# 릴리즈 빌드 마이크로 벤치마크 및 results/*.csv 생성
cargo run --release --bin node-benchmark
```

### 7.2 14개 OS 프로세스 라이브 장애 복구 데모 (`scripts/live_demo.sh`)

```bash
bash scripts/live_demo.sh
```

[scripts/live_demo.sh](scripts/live_demo.sh) 를 실행하면 아래 8단계를 자동으로 시연합니다. 상세 환경 설정과 단계별 출력 해석, 수동 데모 절차는 [docs/demo-quickstart.md](docs/demo-quickstart.md) 를 참고하세요.

1. `depin-node`, `depin-cli` 릴리즈 바이너리 빌드 및 10노드 `cluster_map.json` 생성
2. 로컬 L1 검증자 데몬 4대 실행 (`127.0.0.1:19110~19113`)
3. 스토리지 노드 10대(노드당 1슬롯, `--auto-epoch-secs 2` 자율 에포크 루프) 실행 및 L1 등록
4. `64 KiB`, `48 KiB` 랜덤 파일 2개 생성 후 TCP로 `F_p` 조각 분산 업로드 및 `RegisterObject` 확정
5. 검증자 #3과 스토리지 노드 6대(슬롯 `0~5`)를 `kill -9` 로 강제 종료 (가용 `4 <= T_repair 4` 유도)
6. 생존한 차순위 슬롯 `6`이 자동으로 반장을 승계해 새 조각 복구 및 에포크 정산 완료 확인
7. 검증자 #0을 `kill -9` 후 재시작해 `blocks.jsonl` WAL 재생 및 상태 높이 복구 확인
8. 생존한 4개 스토리지 노드에서 TCP로 조각을 병렬 다운로드해 복원한 2개 파일의 SHA-256 원본 일치 검증

실행 중인 검증자 노드의 `/health` 및 `/status` 높이/블록 해시 일치를 별도로 점검하려면 아래 스크립트를 사용합니다.

```bash
bash scripts/check_validators.sh \
  http://127.0.0.1:19110 \
  http://127.0.0.1:19111 \
  http://127.0.0.1:19112 \
  http://127.0.0.1:19113
```

### 7.3 실시간 블록 및 가상 스웜 웹 익스플로러 (`scripts/explorer_server.py`)

실행 중인 L1 검증자 RPC와 연동해 블록 히스토리, `SubmitSwarmCheckpoint` 필드, 가상 스웜 슬롯 상태 조회 및 파일 업/다운로드를 웹 UI로 확인합니다.

```bash
python3 scripts/explorer_server.py \
  --port 19080 \
  --l1-rpc http://127.0.0.1:19110,http://127.0.0.1:19111,http://127.0.0.1:19112,http://127.0.0.1:19113 \
  --cli-bin ./target/release/depin-cli
```

---

## 8. 현재 구현의 한계 및 향후 과제

프로젝트를 마무리하면서 확인한 기술적 한계와 실서비스 고도화를 위해 남은 과제는 다섯 가지입니다.

1. **초기 저장 중복도 동적 최적화**: 현재 실험 기본값(`k=30, n=100`)은 원본 대비 약 3.3배(`333 MB / 100 MB`)의 초기 저장 공간을 필요로 합니다. 향후에는 스웜의 평균 가동률과 복귀 속도 모델에 맞춰 `n/k` 비율을 동적으로 산정해 초기 저장 오버헤드를 줄여야 합니다.
2. **악의적인 최초 업로드(Byzantine Dealer) 방어**: 현재 [crates/4-node-network/src/storage_daemon.rs](crates/4-node-network/src/storage_daemon.rs) 의 `StoreShard` 수신부는 조각 형식과 `generation` 가드를 검사하고, 다운로드 시 매니페스트 지문 대조 및 복원 후 `object_id` SHA-256 해시 검증으로 오류를 잡아냅니다. 전송 중 변조 차단은 저장 직전 `kzg.verify` 검사를 추가하면 바로 해결되며, **업로더가 처음부터 선형 관계가 깨진 조각과 그에 맞는 지문/루트를 세트로 올리는 공격**까지 막으려면 공개 평가점 `r` 대신 KZG SRS 기반 조각 커밋먼트 또는 기저 커밋먼트(`C_0 ... C_{k-1}`)를 매니페스트에 실어 아래 등식을 저장 전에 검증하고 머클 루트로 원본 `k`개 청크와 `object_id`를 연결해야 합니다.

$$
\mathrm{Commit}(S_i) \overset{?}{=} \sum_{j=0}^{k-1} c_{i,j} C_j
$$

3. **노드 위치 정보(`ip_subnet_hash`, `country_code`) 자동화 및 교차 검증**: 현재 `RegisterMobileNode`는 실행 플래그로 입력한 서브넷 해시와 국가 코드를 자기 선언(Self-reporting) 형태로 등록합니다. 실서비스에서는 P2P 연결 소켓의 실제 IP 프리픽스 해싱, GeoIP 매핑, 검증자 간 RTT 지연시간 교차 검증으로 우회 등록을 막아야 합니다.
4. **클라이언트 과금 및 파일 만료 경제 모델**: 현재 프로토타입에는 업로드 시 스웜 `storage_bounty_pool`에 보상금을 적립하고 에포크마다 반장(5%)과 온라인 노드(95%)에게 `reward_balance`를 분배하는 정산 엔진까지 구현되어 있습니다. 유저 지갑 잔고 검증 및 차감, 파일 용량과 보관 기간(TTL) 기반 요금제, 보증금 소진 시 파일 만료 및 삭제(GC) 규칙은 향후 경제 계층으로 보완해야 합니다.
5. **시뮬레이션 변인 분리 및 실기기 현장 검증**: 24시간 시뮬레이션 수치는 단일 시드(`42`)와 `90%` 복귀 확률 가정에서 얻은 결과이며, 비교군과 초기 중복도 및 복구 시점이 달랐습니다. 후속 연구에서는 동일 초기 중복도 조건에서 지연 복구 효과와 국소 선형 결합 효과를 분리해 측정하고, 실제 스마트폰 단말의 이탈/복귀 로그, 배터리 소모, Wi-Fi/LTE 전환 지연과 함께 **비가용 지속 시간 분포**를 평가할 계획입니다.
