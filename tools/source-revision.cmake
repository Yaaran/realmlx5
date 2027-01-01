# SPDX-License-Identifier: Apache-2.0
# Writes the source revision to OUT, only when it changes: the commit, with
# "-dirty" when tracked files differ from it, or "unknown" outside git.
execute_process(COMMAND git -C "${SRC}" describe --always --dirty --abbrev=12
                OUTPUT_VARIABLE revision OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET RESULT_VARIABLE failed)
if(failed OR NOT revision)
  set(revision unknown)
  # A copy of the source with no git history names its revision in this file.
  if(EXISTS "${SRC}/source-revision.txt")
    file(READ "${SRC}/source-revision.txt" revision)
    string(STRIP "${revision}" revision)
  endif()
endif()
if(EXISTS "${OUT}")
  file(READ "${OUT}" previous)
endif()
if(NOT "${previous}" STREQUAL "${revision}")
  file(WRITE "${OUT}" "${revision}")
endif()
# The same for the tool, which says it in `realmlx5 version`.
if(NOT EXISTS "${OUT}.h" OR NOT "${previous}" STREQUAL "${revision}")
  file(WRITE "${OUT}.h" "#define REALMLX5_SOURCE_REVISION \"${revision}\"\n")
endif()
