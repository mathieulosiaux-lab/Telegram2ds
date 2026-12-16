
#include <3ds.h>
#include <stdio.h>

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    gfxInitDefault();
    consoleInit(GFX_TOP, NULL);

    while (aptMainLoop())
    {
        hidScanInput();
        u32 keys = hidKeysDown();

        consoleClear();

        printf("\x1b[1;34mTELEGRAM 2DS\x1b[0m\n");
        printf("------------------------------\n\n");

        printf("Bienvenue !\n\n");
        printf("1. Messages\n");
        printf("2. Contacts\n");
        printf("3. Photos et videos\n");
        printf("4. Appels audio\n\n");

        printf("------------------------------\n");
        printf("Prototype de l'interface\n");
        printf("\nSTART : quitter\n");

        gfxFlushBuffers();
        gfxSwapBuffers();
        gspWaitForVBlank();

        if (keys & KEY_START)
            break;
    }

    gfxExit();
    return 0;
}
