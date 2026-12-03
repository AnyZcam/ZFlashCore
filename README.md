# ZFlashCore

> [!WARNING]
> **This is an independent open-source project — NOT affiliated with Nikon Corporation.**
>
> - 100% original code written by AI agents
> - Uses NO exploits or Nikon code/keys; relies solely on the camera's unprotected service boot mode via CFB/SD card.
> - Provided strictly for educational purposes,
> - This software is provided "AS IS", with NO warranty.
> - Although designed to minimize risk, permanent camera damage ("bricking") is still possible and may void your warranty.

The small program a Nikon Z camera starts from its memory card. Once it is
running, the [ZFlashKit](https://github.com/AnyZcam/ZFlashKit) app can talk to
the camera over USB to install or remove plugins.

## Get it

You don't need to download it yourself: ZFlashKit puts the right one on your
memory card. Ready-made files for each camera are also in [dist/](dist/).

## Start your camera from it

1. Put the memory card with ZFlashCore in the camera.
2. Hold the buttons ZFlashKit shows you for your camera, and switch the camera on.
3. Connect the camera to your computer with a USB cable.

To use the camera as usual, switch it on without holding those buttons.

## Build it yourself

On Ubuntu 24.04 with `aarch64-linux-gnu-gcc`, `python3` and `python3-capstone`:

```sh
python3 scripts/build.py --model zr
```

## License

Free to use and share, not for commercial use ([CC BY-NC-SA 4.0](LICENSE)).
