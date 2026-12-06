/* Freestanding shim: fors.c includes <stdlib.h> but uses nothing from it.
 * Left empty on purpose -- if the vendored code ever starts calling malloc or
 * abort, this should fail to compile rather than silently resolve to something
 * that pulls in a heap the target does not have. */
