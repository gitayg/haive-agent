MoorAI KVM

To set this board up, copy the settings file from your hub onto this drive, next to this file:

    moorai-kvm.txt      (in the hub: Add device, "Set up a KVM board")

Then put the card in the board and start it. The board reads the file once and deletes it.

Without that file the board makes its own access code, and writes it here as kvm-access.txt.

The board is managed from the hub. It has no sign-in of its own, with a keyboard or over SSH.
