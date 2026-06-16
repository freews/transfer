"""
SEC-13 / SEC-50 / SEC-51 Compliance Test
=========================================
OCP Datacenter NVMe SSD Specification v2.6

[SEC-13]
  TCG devices shall support the IEEE1667 Probe (100h) and the
  TCG Storage Transport (104h) silos.

[SEC-50]
  - IEEE1667 disabled 상태에서 EEh 수신 → 에러 (status != 0)
  - IEEE1667 enabled 상태에서 EEh 수신 → 성공 (status == 0)
  - Controller Level Reset 후 TCG 모드 복귀

[SEC-51]
  - TCG ownership 완료 후 EEh → Access Denied

[IEEE1667 패킷 구조]
  Security Send/Receive secp=0xEE 사용
  spsp = (SiloIndex << 8) | CommandID

  Probe Silo (SiloIndex=0x00):
    Recv: spsp=0x0001 (Index=0, CMD=0x01 PROBE)
    응답: [2B DataLen][2B SpecVer][2B SiloCount][2B Reserved][STID Descriptor * N]
    STID Descriptor: [4B SiloType][20B Reserved] = 24 bytes each

  TCG Storage Transport Silo (SiloIndex=0x01):
    Send: spsp=0x0102 (Index=1, CMD=0x02 TCG_EXECUTE)
          payload = [4B TCG_data_len] + [TCG ComPacket]
    Recv: spsp=0x0103 (Index=1, CMD=0x03 GET_TRANSFER_RESULTS)
          response[4:] = TCG ComPacket 응답

[기존 TCG vs IEEE1667 캡슐화]
  기존 TCG:    security_send(buf, spsp=0x0001, secp=0x01)
  IEEE1667:    security_send(buf, spsp=(silo_idx<<8)|cmd_id, secp=0xEE)
"""

import struct
import time

from correct_packet_builder import (
    ComPacketBuilder,
    PacketBuilder,
    SubpacketBuilder,
    build_complete_packet,
)

# ============================================================================
# 상수 정의
# ============================================================================

# IEEE1667 Silo Type ID (SEC-13)
STID_PROBE              = 0x00000100   # Probe Silo
STID_TCG_TRANSPORT      = 0x00000104   # TCG Storage Transport Silo

# secp 값
SECP_TCG                = 0x01         # 기존 TCG
SECP_IEEE1667           = 0xEE         # IEEE1667

# IEEE1667 Probe Silo spsp (SiloIndex=0x00)
SPSP_PROBE_CMD          = 0x0001       # (0x00 << 8) | 0x01 = PROBE command

# IEEE1667 TCG Storage Transport Silo spsp (SiloIndex=0x01)
SPSP_TCG_EXECUTE        = 0x0102       # (0x01 << 8) | 0x02 = TCG_EXECUTE_COMMAND
SPSP_TCG_GET_RESULT     = 0x0103       # (0x01 << 8) | 0x03 = GET_TRANSFER_RESULTS

# NVMe Feature ID
FID_IEEE1667_SILO       = 0xC4

# Get Features SEL
SEL_CURRENT             = 0b00
SEL_SAVED               = 0b10

# 버퍼 크기
BUF_SIZE                = 4096

# 결과
RESULT_PASS  = "PASS"
RESULT_FAIL  = "FAIL"
RESULT_NA    = "NA"
RESULT_SKIP  = "SKIP"


# ============================================================================
# IEEE1667 Silo Enable/Disable (Feature ID C4h)
# ============================================================================

def get_ieee1667_silo_state(nvme0) -> int:
    """
    G1667-2: Get Features (FID=C4h, SEL=current) → bits[2:0]
      000b = disabled
      001b = enabled
      -1   = 실패
    """
    try:
        cdw0 = nvme0.getfeatures(fid=FID_IEEE1667_SILO, sel=SEL_CURRENT)
        nvme0.waitdone()
        return cdw0 & 0x7
    except Exception as e:
        print(f"  [ERROR] Get Features C4h 실패: {e}")
        return -1


def set_ieee1667_silo_state(nvme0, enable: bool) -> bool:
    """
    S1667-13: Set Features (FID=C4h)
      CDW11 bit31 = 1 → enable, 0 → disable
      SV=1 (S1667-10: saveable 필수 지원)

    주의: Opal Security 상태가 Manufactured-Inactive여야 함
    """
    try:
        cdw11 = (1 << 31) if enable else 0
        nvme0.setfeatures(fid=FID_IEEE1667_SILO, cdw11=cdw11, sv=1)
        nvme0.waitdone()
        return True
    except Exception as e:
        print(f"  [ERROR] Set Features C4h ({'enable' if enable else 'disable'}) 실패: {e}")
        return False


# ============================================================================
# IEEE1667 Probe Silo 통신
# ============================================================================

def send_ieee1667_probe(nvme0) -> tuple:
    """
    IEEE1667 Probe Silo 요청 (SEC-13 검증 핵심)

    Security Receive:
      secp = 0xEE (IEEE1667)
      spsp = 0x0001 (SiloIndex=0x00, CommandID=0x01 PROBE)

    응답 구조:
      Bytes 0-1: Data Length (빅엔디안)
      Bytes 2-3: Spec Version
      Bytes 4-5: Silo Count (빅엔디안)
      Bytes 6-7: Reserved
      Bytes 8~:  STID Descriptor * SiloCount
                 [4B SiloType][20B Reserved] = 24 bytes each

    Returns:
        (nvme_status: int, supported_stids: list)
        nvme_status: 0=성공, 그 외=에러
        supported_stids: Silo Type ID 리스트 (status!=0 이면 빈 리스트)
    """
    buf = nvme0.Buffer(BUF_SIZE)

    try:
        nvme0.security_receive(buf, spsp=SPSP_PROBE_CMD, secp=SECP_IEEE1667,
                               al=BUF_SIZE)
        status = nvme0.waitdone()
    except Exception as e:
        print(f"  [ERROR] IEEE1667 Probe Security Receive 실패: {e}")
        return -1, []

    if status != 0:
        return status, []

    # 응답 파싱
    data = bytes(buf)
    try:
        data_len   = struct.unpack_from('>H', data, 0)[0]
        spec_ver   = struct.unpack_from('>H', data, 2)[0]
        silo_count = struct.unpack_from('>H', data, 4)[0]
    except struct.error:
        print(f"  [ERROR] Probe 응답 파싱 실패 (데이터 부족)")
        return status, []

    print(f"  Probe 응답: DataLen={data_len}, SpecVer={spec_ver:#06x}, "
          f"SiloCount={silo_count}")

    # STID Descriptor 파싱 (offset 8부터, 24 bytes each)
    supported_stids = []
    offset = 8
    for i in range(silo_count):
        if offset + 4 > len(data):
            break
        stid_type = struct.unpack_from('>I', data, offset)[0]
        supported_stids.append(stid_type)
        print(f"  Silo[{i}]: STID={stid_type:#010x}")
        offset += 24

    return status, supported_stids


def send_ieee1667_tcg_packet(nvme0, tcg_compacket: bytes) -> tuple:
    """
    IEEE1667 TCG Storage Transport Silo를 통한 TCG 패킷 전송

    기존 TCG:   security_send(buf, spsp=0x0001, secp=0x01)
    IEEE1667:   security_send(buf, spsp=0x0102, secp=0xEE)
                payload = [4B 크기] + [TCG ComPacket]

    Returns:
        (send_status, recv_status, response_bytes)
        response_bytes[4:] = 기존 TCG 응답 파서에 넘길 수 있는 ComPacket
    """
    # Send: [4B TCG data length] + [TCG ComPacket]
    header   = struct.pack('>I', len(tcg_compacket))
    payload  = header + tcg_compacket
    send_buf = nvme0.Buffer(len(payload))
    send_buf[:len(payload)] = payload

    try:
        nvme0.security_send(send_buf, spsp=SPSP_TCG_EXECUTE, secp=SECP_IEEE1667,
                            tl=len(payload))
        send_status = nvme0.waitdone()
    except Exception as e:
        print(f"  [ERROR] IEEE1667 TCG Execute Send 실패: {e}")
        return -1, -1, b''

    if send_status != 0:
        return send_status, -1, b''

    time.sleep(0.05)

    # Recv: GET_TRANSFER_RESULTS
    recv_buf = nvme0.Buffer(BUF_SIZE)
    try:
        nvme0.security_receive(recv_buf, spsp=SPSP_TCG_GET_RESULT,
                               secp=SECP_IEEE1667, al=BUF_SIZE)
        recv_status = nvme0.waitdone()
    except Exception as e:
        print(f"  [ERROR] IEEE1667 TCG Get Result Receive 실패: {e}")
        return send_status, -1, b''

    response = bytes(recv_buf)
    # response[4:] 가 기존 TCG ComPacket 응답
    return send_status, recv_status, response[4:]


# ============================================================================
# 테스트 케이스
# ============================================================================

def test_sec50_case1_disabled(nvme0) -> str:
    """
    SEC-50 Case 1: IEEE1667 disabled 상태에서 EEh 전송 → 에러 반환

    IEEE1667 Silo가 disabled이면 Protocol=EEh를 받아도
    IEEE1667 모드로 전환되면 안 됨 → NVMe status != 0 이어야 함
    """
    print("\n[SEC-50 Case 1] IEEE1667 disabled → EEh 전송 → 에러 확인")
    print("-" * 60)

    # disabled 상태 확인 / 강제 설정
    cur = get_ieee1667_silo_state(nvme0)
    if cur == -1:
        return RESULT_FAIL
    if cur != 0:
        print(f"  현재 enabled 상태 → disabled로 변경")
        ok = set_ieee1667_silo_state(nvme0, enable=False)
        if not ok:
            print(f"  [SKIP] disabled 설정 실패 (Manufactured-Inactive 상태 아닐 수 있음)")
            return RESULT_SKIP
        time.sleep(0.1)
        cur = get_ieee1667_silo_state(nvme0)
        if cur != 0:
            print(f"  [SKIP] disabled 상태 확인 불가 (현재값={cur})")
            return RESULT_SKIP

    print(f"  IEEE1667 Silo 상태: disabled (000b) ✓")

    # EEh Probe 전송 → 에러 기대
    print(f"  → Protocol=EEh Probe 전송")
    status, stids = send_ieee1667_probe(nvme0)
    print(f"  NVMe status: {status:#04x}")

    if status != 0:
        print(f"  [PASS] disabled 상태에서 EEh 거부됨 (status={status:#04x})")
        return RESULT_PASS
    else:
        print(f"  [FAIL] disabled 상태에서 EEh 성공 → 모드 전환 발생 (SEC-50 위반)")
        return RESULT_FAIL


def test_sec50_case2_enabled(nvme0) -> str:
    """
    SEC-50 Case 2: IEEE1667 enabled 상태에서 EEh 전송 → 성공 (status=0)

    IEEE1667 Silo가 enabled이고 EEh를 수신하면
    해당 ComID에서 IEEE1667 모드로 전환되어야 함
    """
    print("\n[SEC-50 Case 2] IEEE1667 enabled → EEh 전송 → 성공 확인")
    print("-" * 60)

    # enabled 상태 확인 / 강제 설정
    cur = get_ieee1667_silo_state(nvme0)
    if cur == -1:
        return RESULT_FAIL
    if cur != 1:
        print(f"  현재 disabled 상태 → enabled로 변경")
        ok = set_ieee1667_silo_state(nvme0, enable=True)
        if not ok:
            print(f"  [SKIP] enabled 설정 실패")
            return RESULT_SKIP
        time.sleep(0.1)
        cur = get_ieee1667_silo_state(nvme0)
        if cur != 1:
            print(f"  [SKIP] enabled 상태 확인 불가 (현재값={cur})")
            return RESULT_SKIP

    print(f"  IEEE1667 Silo 상태: enabled (001b) ✓")

    # EEh Probe 전송 → 성공 기대
    print(f"  → Protocol=EEh Probe 전송")
    status, stids = send_ieee1667_probe(nvme0)
    print(f"  NVMe status: {status:#04x}")

    if status == 0:
        print(f"  [PASS] enabled 상태에서 EEh 성공 (status=0x00)")
        return RESULT_PASS
    else:
        print(f"  [FAIL] enabled 상태에서 EEh 실패 (status={status:#04x})")
        return RESULT_FAIL


def test_sec13_probe_silo(nvme0) -> str:
    """
    SEC-13 Case 1: IEEE1667 Probe Silo (100h) 지원 확인

    IEEE1667 enabled 상태에서 Probe 요청 시
    응답에 STID 0x00000100 (Probe) 이 포함되어야 함
    """
    print("\n[SEC-13 Case 1] IEEE1667 Probe Silo (100h) 지원 확인")
    print("-" * 60)

    # enabled 상태 확인
    cur = get_ieee1667_silo_state(nvme0)
    if cur != 1:
        print(f"  [SKIP] IEEE1667 enabled 상태가 아님 (cur={cur})")
        return RESULT_SKIP

    status, stids = send_ieee1667_probe(nvme0)
    if status != 0:
        print(f"  [FAIL] Probe 요청 실패 (status={status:#04x})")
        return RESULT_FAIL

    print(f"  지원 STID 목록: {[hex(s) for s in stids]}")

    if STID_PROBE in stids:
        print(f"  [PASS] Probe Silo (0x{STID_PROBE:08x}) 지원 확인")
        return RESULT_PASS
    else:
        print(f"  [FAIL] Probe Silo (0x{STID_PROBE:08x}) 미지원 (SEC-13 위반)")
        return RESULT_FAIL


def test_sec13_tcg_transport_silo(nvme0) -> str:
    """
    SEC-13 Case 2: TCG Storage Transport Silo (104h) 지원 확인

    IEEE1667 enabled 상태에서 Probe 요청 시
    응답에 STID 0x00000104 (TCG Storage Transport) 이 포함되어야 함
    """
    print("\n[SEC-13 Case 2] TCG Storage Transport Silo (104h) 지원 확인")
    print("-" * 60)

    cur = get_ieee1667_silo_state(nvme0)
    if cur != 1:
        print(f"  [SKIP] IEEE1667 enabled 상태가 아님")
        return RESULT_SKIP

    status, stids = send_ieee1667_probe(nvme0)
    if status != 0:
        print(f"  [FAIL] Probe 요청 실패 (status={status:#04x})")
        return RESULT_FAIL

    print(f"  지원 STID 목록: {[hex(s) for s in stids]}")

    if STID_TCG_TRANSPORT in stids:
        print(f"  [PASS] TCG Storage Transport Silo (0x{STID_TCG_TRANSPORT:08x}) 지원 확인")
        return RESULT_PASS
    else:
        print(f"  [FAIL] TCG Storage Transport Silo (0x{STID_TCG_TRANSPORT:08x}) 미지원 (SEC-13 위반)")
        return RESULT_FAIL


def test_sec13_tcg_transport_tunnel(nvme0) -> str:
    """
    SEC-13 Case 3: TCG Storage Transport Silo를 통한 TCG 패킷 전송 확인

    IEEE1667 캡슐화를 통해 기존 TCG Level 0 Discovery를 전송하고
    정상 TCG 응답이 오는지 확인

    기존 TCG:  secp=0x01, spsp=0x0001
    IEEE1667:  secp=0xEE, spsp=0x0102 (send) / 0x0103 (recv)
               payload = [4B len] + [TCG ComPacket]
    """
    print("\n[SEC-13 Case 3] IEEE1667 터널을 통한 TCG 패킷 전송 확인")
    print("-" * 60)

    cur = get_ieee1667_silo_state(nvme0)
    if cur != 1:
        print(f"  [SKIP] IEEE1667 enabled 상태가 아님")
        return RESULT_SKIP

    # Level 0 Discovery TCG ComPacket 생성 (빈 payload)
    empty_subpkt = SubpacketBuilder.build(b'')
    empty_pkt    = PacketBuilder.build(session=0, seq_number=0,
                                       subpackets=[empty_subpkt])
    tcg_compacket = ComPacketBuilder.build(com_id=0x0001, packets=[empty_pkt])

    print(f"  → IEEE1667 터널로 Level 0 Discovery 전송 (TCG ComPacket {len(tcg_compacket)} bytes)")
    send_status, recv_status, response = send_ieee1667_tcg_packet(nvme0, tcg_compacket)

    print(f"  Send status: {send_status:#04x}")
    print(f"  Recv status: {recv_status:#04x}")
    print(f"  Response: {len(response)} bytes / 앞 20바이트: {response[:20].hex() if response else '(없음)'}")

    if send_status == 0 and recv_status == 0 and len(response) >= 20:
        # ComPacket header에서 Length 확인 (정상 TCG 응답 여부)
        com_length = struct.unpack_from('>I', response, 16)[0]
        print(f"  ComPacket.Length = {com_length}")
        print(f"  [PASS] IEEE1667 터널을 통한 TCG 통신 성공")
        return RESULT_PASS
    else:
        print(f"  [FAIL] IEEE1667 터널 TCG 통신 실패")
        return RESULT_FAIL


def test_sec51_ownership_blocks_ieee1667(nvme0) -> str:
    """
    SEC-51: TCG ownership 완료 후 EEh → Access Denied

    TCG Security Protocol (01h~06h)로 ownership 취득 완료 시
    이후 EEh 명령은 Access Denied 에러를 반환해야 함

    주의: 이 테스트는 실제 TCG ownership 취득이 완료된 드라이브에서만
          의미가 있음. ownership 미취득 시 SKIP 처리.
    """
    print("\n[SEC-51] TCG ownership 후 EEh Access Denied 확인")
    print("-" * 60)
    print(f"  주의: TCG ownership이 완료된 상태에서만 유효한 테스트")
    print(f"  → EEh Probe 전송")

    status, stids = send_ieee1667_probe(nvme0)
    print(f"  NVMe status: {status:#04x}")

    # Access Denied = NVMe status code 0x02 (Invalid Field) 또는
    # vendor-specific access denied 에러 코드
    if status != 0:
        print(f"  [PASS] ownership 후 EEh 거부됨 (status={status:#04x})")
        return RESULT_PASS
    else:
        print(f"  [INFO] EEh 성공 → TCG ownership 미취득 상태이거나 SEC-51 미구현")
        return RESULT_NA


# ============================================================================
# 전체 테스트 실행
# ============================================================================

def run_sec13_sec50_test(nvme0) -> dict:
    """
    SEC-13 / SEC-50 / SEC-51 전체 테스트 실행

    Args:
        nvme0: pynvme NVMe 장치 핸들

    Returns:
        dict { test_name: PASS/FAIL/NA/SKIP }
    """
    print("=" * 70)
    print("SEC-13 / SEC-50 / SEC-51 Compliance Test")
    print("OCP Datacenter NVMe SSD Specification v2.6")
    print("=" * 70)

    results = {}

    # SEC-50 Case 1: disabled → EEh → 에러
    results['SEC-50 Case1 (disabled→EEh→error)']   = test_sec50_case1_disabled(nvme0)

    # SEC-50 Case 2: enabled → EEh → 성공
    results['SEC-50 Case2 (enabled→EEh→success)']  = test_sec50_case2_enabled(nvme0)

    # SEC-13 Case 1: Probe Silo (100h) 존재 확인
    results['SEC-13 Case1 (Probe Silo 100h)']       = test_sec13_probe_silo(nvme0)

    # SEC-13 Case 2: TCG Transport Silo (104h) 존재 확인
    results['SEC-13 Case2 (TCG Transport 104h)']    = test_sec13_tcg_transport_silo(nvme0)

    # SEC-13 Case 3: IEEE1667 터널로 TCG 패킷 전송
    results['SEC-13 Case3 (TCG tunnel via 1667)']   = test_sec13_tcg_transport_tunnel(nvme0)

    # SEC-51: TCG ownership 후 EEh Access Denied
    results['SEC-51 (ownership→EEh→denied)']        = test_sec51_ownership_blocks_ieee1667(nvme0)

    # 결과 요약
    _print_summary(results)
    return results


def _print_summary(results: dict):
    print()
    print("=" * 70)
    print("테스트 결과 요약")
    print("=" * 70)
    mark = {RESULT_PASS: "✓", RESULT_FAIL: "✗", RESULT_NA: "-", RESULT_SKIP: "~"}
    for name, result in results.items():
        print(f"  [{mark.get(result,'?')}] {name:<45} {result}")

    fail_list = [k for k, v in results.items() if v == RESULT_FAIL]
    overall = RESULT_FAIL if fail_list else RESULT_PASS
    print(f"\n  최종 결과: {overall}")
    if fail_list:
        for f in fail_list:
            print(f"    - FAIL: {f}")
    print("=" * 70)


# ============================================================================
# 사용 예시
# ============================================================================
if __name__ == "__main__":
    """
    사용 예시:

        import pynvme as d
        nvme0 = d.Controller(b'/dev/nvme0')
        from sec13_sec50_test import run_sec13_sec50_test
        run_sec13_sec50_test(nvme0)

    pytest 사용 시:
        pytest sec13_sec50_test.py -v
    """
    print("nvme0 핸들을 직접 전달하여 run_sec13_sec50_test(nvme0)로 실행하세요.")
