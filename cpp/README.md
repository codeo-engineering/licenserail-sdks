# LicenseRail (C++ and C)

Client SDK for [LicenseRail](https://licenserail.com) licensing, with a C ABI. MIT.

In your `CMakeLists.txt`, after `add_executable(my-app ...)`:

```cmake
include(FetchContent)
set(LICENSERAIL_BUILD_TESTS OFF)
FetchContent_Declare(licenserail
  GIT_REPOSITORY https://github.com/codeo-engineering/licenserail-sdks.git
  GIT_TAG v0.1.10
  SOURCE_SUBDIR cpp)
FetchContent_MakeAvailable(licenserail)
target_compile_features(my-app PRIVATE cxx_std_17)
target_link_libraries(my-app PRIVATE licenserail)
```

It needs CMake 3.18 or newer, a C++17 compiler and libcurl (or `set(LICENSERAIL_WITH_CURL OFF)` and your own transport).

Activation, offline verification, floating seats and keyless trials: see the
[C++ and C SDK docs](https://licenserail.com/docs/sdks/cpp/) and the [quickstart](https://licenserail.com/docs/quickstart/).
