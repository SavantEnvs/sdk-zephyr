# Injected with -DCMAKE_PROJECT_INCLUDE by mayhem/build.sh into every fuzz build, so the (upstream)
# apps need no edit. It adjusts the native_simulator runner, which Zephyr compiles and links apart
# from the Zephyr image:
#  - links mayhem/lsan_off.c's object (LeakSanitizer off; the image's own symbols are localized, so
#    the hook must live in the runner);
#  - compiles the runner with $DEBUG_FLAGS too (DWARF <= 3 in every CU, not only the image's).
if(TARGET native_simulator AND DEFINED LSAN_OFF_OBJ AND NOT MAYHEM_RUNNER_DONE)
  set(MAYHEM_RUNNER_DONE TRUE)
  set_property(TARGET native_simulator APPEND PROPERTY RUNNER_LINK_LIBRARIES "${LSAN_OFF_OBJ}")
  separate_arguments(_dbg UNIX_COMMAND "${MAYHEM_DEBUG_FLAGS}")
  target_compile_options(native_simulator INTERFACE ${_dbg})
endif()
