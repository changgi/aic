---
name: aic-mcp-connect
description: aic 무결성 검사기를 MCP 서버로 Claude Desktop·Claude Code에 연결해 자연어로 검사·베이스라인 비교를 호출한다. "MCP로 연결", "클로드에서 검사", "aic 도구 붙이기" 요청에 사용한다.
---

# aic-mcp-connect — MCP 서버 연결

aic는 MCP 도구 5개를 제공한다. 파일 경로는 **서버가 도는 PC의 경로**여야 한다(원격 Claude가
아니라 로컬 프로세스가 읽는다). 폐쇄망 PC라면 Claude Desktop을 같은 PC에 설치한다.

## 제공 도구

| 도구 | 입력 | 반환 |
|---|---|---|
| `check_file` | `file_path`, `include_hash` | 파일 1건 상세 리포트 |
| `check_directory` | `directory`, `recursive`, `problem_only`, `max_files` | 요약 + 문제 파일 목록 |
| `detect_file_type` | `file_path` | 형식·신뢰도·확장자 일치 여부 |
| `save_baseline` | `directory`, `baseline_path` | 저장된 항목 수 |
| `compare_baseline` | `directory`, `baseline_path`, `include_unchanged` | 변경·추가·삭제·이동 목록 |

## 1. 설치

```bash
pip install "aic[mcp]"
python -c "import aic.mcp_server as m; print(m.HAS_MCP)"   # True 여야 한다
```

## 2. Claude Desktop 설정 (Windows)

`%APPDATA%\Claude\claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "aic": {
      "command": "python",
      "args": ["-m", "aic.mcp_server"],
      "env": { "PYTHONIOENCODING": "utf-8" }
    }
  }
}
```

macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`.
가상환경을 쓰면 `command`를 `C:\\venv\\Scripts\\python.exe`처럼 절대 경로로 적는다.
설정 후 Claude Desktop을 완전히 종료했다가 다시 켠다(도구 목록에 `aic`가 보여야 한다).

## 3. Claude Code

```bash
claude mcp add aic -- python -m aic.mcp_server
claude mcp list
```

## 4. 호출 예 (자연어)

- "`D:\이관\2026Q4` 폴더를 검사해서 문제 파일만 알려줘"
  → `check_directory(directory="D:\\이관\\2026Q4", problem_only=True)`
- "이 PDF가 깨졌는지 해시까지 봐줘"
  → `check_file(file_path="D:\\이관\\공문001.pdf", include_hash=True)`
- "지난 분기 베이스라인과 비교해서 바뀐 것만 표로"
  → `compare_baseline(directory=..., baseline_path=..., include_unchanged=False)`

## 5. 문제 해결

| 증상 | 원인 | 조치 |
|---|---|---|
| 도구가 안 보임 | `mcp` 미설치 또는 JSON 오류 | `pip install "aic[mcp]"`, JSON 쉼표 확인 |
| `MCP 라이브러리가 필요합니다` | extras 없이 설치 | `pip install "aic[mcp]"` |
| 경로 오류 | 서버 PC에 없는 경로 | 절대 경로로 다시 지정 |
| 한글 깨짐(Windows) | 콘솔 코드페이지 | `PYTHONIOENCODING=utf-8`, `chcp 65001` |

## 원격 배포와의 경계

REST API(`aic-api`)를 원격 서버에 올렸다면 MCP 대신 API를 쓰는 편이 안전하다. MCP 도구는
로컬 파일 시스템 접근을 전제하므로, 외부에 열어 둔 서버에 붙이지 않는다.
