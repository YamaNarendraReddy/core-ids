#ifndef ESP32_IDS_TRANSPORT_CAN_HPP
#define ESP32_IDS_TRANSPORT_CAN_HPP

#include "ids_embedded/ids_engine.hpp"

#include <cstdint>

namespace ids_fw {

class CanTransport {
public:
    bool init(ids::IdsEngine& engine) noexcept;
    void poll(ids::IdsEngine& engine, uint64_t now_us) noexcept;
    void publish_alert(const ids::DetectionEvent& ev) noexcept;

private:
    bool ready_{false};
};

} // namespace ids_fw

#endif // ESP32_IDS_TRANSPORT_CAN_HPP
