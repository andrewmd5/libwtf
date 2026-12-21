#include "wtf.hpp"

#include <utility>

wtf::Result<wtf::Client> CreateCppHeaderClient(
    const wtf::Context& context,
    wtf::SessionHandlers handlers
) {
    return wtf::Client::Create(
        context,
        {
            .url = "https://localhost:4433/",
        },
        std::move(handlers)
    );
}

#ifdef WTF_EXPERIMENTAL_ICE
wtf::Result<wtf::Ice> CreateCppHeaderIce(
    const wtf::Context& context,
    wtf::IceHandlers handlers
) {
    return wtf::Ice::Create(
        context,
        {
            .role = wtf::IceRole::kControlling,
        },
        std::move(handlers)
    );
}
#endif
