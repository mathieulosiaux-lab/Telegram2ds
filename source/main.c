#include <3ds.h>
#include <stdio.h>
#include "telegram_client.h"

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    gfxInitDefault();
    consoleInit(GFX_TOP, NULL);

    tg_client_init();

    while (aptMainLoop())
    {
        hidScanInput();
        u32 keys = hidKeysDown();

        consoleClear();

        printf("\x1b[1;34mTELEGRAM 2DS\x1b[0m\n");
        printf("------------------------------\n\n");
        printf("Client Telegram independant\n\n");
        printf("1. Messages (a venir)\n");
        printf("2. Contacts (a venir)\n");
        printf("3. Photos et videos (a venir)\n");
        printf("4. Appels audio (a venir)\n\n");
        printf("------------------------------\n");
        printf("%s\n", tg_client_status_text());
        printf("\nA : actualiser l'ecran\n");
        printf("START : quitter\n");

        gfxFlushBuffers();
        gfxSwapBuffers();
        gspWaitForVBlank();

        if (keys & KEY_START)
            break;
    }

    tg_client_shutdown();
    gfxExit();
    return 0;
}
