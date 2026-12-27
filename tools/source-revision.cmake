# Writes the source revision to OUT, only when it changes: the commit, with
# "-dirty" when tracked files differ from it, or "unknown" outside git.
execute_process(COMMAND git -C "${SRC}" describe --always --dirty --abbrev=12
                OUTPUT_VARIABLE revision OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET RESULT_VARIABLE failed)
if(failed OR NOT revision)
  set(revision unknown)
endif()
if(EXISTS "${OUT}")
  file(READ "${OUT}" previous)
endif()
if(NOT "${previous}" STREQUAL "${revision}")
  file(WRITE "${OUT}" "${revision}")
endif()
