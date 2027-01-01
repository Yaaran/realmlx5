// Which command queue register values the driver may bind over.
#include "command_queue_ownership.hpp"
#include <cassert>

int main() {
    using cx5_native::command_queue_available;
    assert(command_queue_available(0, 0));
    assert(command_queue_available(0, 0x00000056));  // Unbound, with its geometry.
    assert(command_queue_available(0, 0x80000156));  // A cold ConnectX-5 Ex.
    assert(command_queue_available(1, 0xc6d94156));  // A ConnectX-7 after a function level reset.
    assert(!command_queue_available(1, 0xc6d94056)); // The same address, in use by a full driver.
    assert(!command_queue_available(0, 0x80000056));
    assert(!command_queue_available(1, 0));
    assert(!command_queue_available(1, 0xc6d94256)); // Modes 2 to 7: not known to be free.
    assert(!command_queue_available(1, 0xc6d94356));
    assert(!command_queue_available(1, 0xc6d94556));
    assert(!command_queue_available(0xffffffff, 0xffffffff)); // The card is gone.
}
