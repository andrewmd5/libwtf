# Apply a selected patch once to a vendored checkout.
function(wtf_apply_vendor_patch source patch)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${patch}")
    execute_process(COMMAND "${GIT_EXECUTABLE}" apply --reverse --check "${patch}"
        WORKING_DIRECTORY "${source}" RESULT_VARIABLE already_applied OUTPUT_QUIET ERROR_QUIET)
    if(already_applied EQUAL 0)
        return()
    endif()
    execute_process(COMMAND "${GIT_EXECUTABLE}" apply --check "${patch}"
        WORKING_DIRECTORY "${source}" RESULT_VARIABLE status ERROR_VARIABLE reason)
    if(NOT status EQUAL 0)
        message(FATAL_ERROR "Cannot apply ${patch}: ${reason}")
    endif()
    execute_process(COMMAND "${GIT_EXECUTABLE}" apply "${patch}"
        WORKING_DIRECTORY "${source}" COMMAND_ERROR_IS_FATAL ANY)
endfunction()

# Later patches can replace context lines from earlier patches. Inspect the applied suffix first.
function(wtf_apply_vendor_patch_series source)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${ARGN})
    set(patches ${ARGN})
    list(REVERSE patches)
    set(pending)
    foreach(patch IN LISTS patches)
        execute_process(COMMAND "${GIT_EXECUTABLE}" apply --reverse --check "${patch}"
            WORKING_DIRECTORY "${source}" RESULT_VARIABLE applied OUTPUT_QUIET ERROR_QUIET)
        if(applied EQUAL 0)
            break()
        endif()
        list(PREPEND pending "${patch}")
    endforeach()
    foreach(patch IN LISTS pending)
        wtf_apply_vendor_patch("${source}" "${patch}")
    endforeach()
endfunction()
