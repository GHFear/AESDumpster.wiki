# UE 4.0 ‐ 5.1

To dump the AES key from an Unreal Engine 4.0 -> 5.1 game, you can dump it from memory by hooking DecryptData() with MinHook.<br>
1. First you need to hook ```DecryptData()```, which can be found in ```/Engine/Source/Runtime/Core/Private/Misc/AES.cpp```
```
void FAES::DecryptData(uint8* Contents, uint32 NumBytes, const uint8* KeyBytes, uint32 NumKeyBytes)
```
2. Then you dump the key from the data pointer location ```const uint8* KeyBytes``` by reading the memory from that location with a length of ```uint32 NumKeyBytes```

# UE 5.2 -> 5.5

To dump the AES key from an Unreal Engine 5.2 -> 5.5 game: <br>
1. First you need to hook ```AesDecryptExpand()```, which can be found in ```/Engine/Source/Runtime/Core/Private/Misc/AES.cpp```

```static inline void AesDecryptExpand(FAesExpandedKey* DecryptKey, const uint8* Key)
```

2. Then you dump the key from the data pointer location ```const uint8* Key``` by reading the memory from that location with a length of ```256```

# CryptoPP

To dump the AES key from an Unreal Engine 4.0 -> 5.1 game, you can dump it from memory by hooking DecryptData() with MinHook.<br>
1. First you need to hook ```DecryptData()```, which can be found in ```/Engine/Source/Runtime/Core/Private/Misc/AES.cpp```
```

```
2. Then you dump the key from the data pointer location ```const uint8* KeyBytes``` by reading the memory from that location with a length of ```uint32 NumKeyBytes```