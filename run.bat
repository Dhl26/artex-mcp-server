@echo off
rem Launch ARTEX MCP Server in stdio mode
set PYTHONUNBUFFERED=1
python "%~dp0server.py" %*
