# UE 4.0 ‐ 5.1

To dump the AES key from an Unreal Engine 4.0 -> 5.1 game, you can dump it from memory by hooking DecryptData() with MinHook.<br>
1. First you need to hook ```DecryptData()```, which can be found in ```/Engine/Source/Runtime/Core/Private/Misc/AES.cpp```
```
void FAES::DecryptData(uint8* Contents, uint32 NumBytes, const uint8* KeyBytes, uint32 NumKeyBytes)
{
	uint32 rk[RKLENGTH(AES_KEYBITS)] = { 0 };
	int32 nrounds;

	checkf((NumBytes & (AESBlockSize - 1)) == 0, TEXT("NumBytes needs to tbe a multiple of 16 bytes"));
	checkf(NumKeyBytes >= KEYLENGTH(AES_KEYBITS), TEXT("AES key needs to be at least %d characters"), KEYLENGTH(AES_KEYBITS));

	// Set up the rk buffer
	nrounds = rijndaelSetupDecrypt(rk, KeyBytes, AES_KEYBITS);

	// Decrypt the data a block at a time
	for( uint32 Offset = 0; Offset < NumBytes; Offset += AESBlockSize )
	{
		rijndaelDecrypt( rk, nrounds, Contents + Offset, Contents + Offset );
	}
}
```
2. Then you dump the key from the data pointer location ```const uint8* KeyBytes``` by reading the memory from that location with a length of ```uint32 NumKeyBytes```

# UE 5.2 -> 5.5

To dump the AES key from an Unreal Engine 5.2 -> 5.5 game: <br>
1. First you need to hook ```AesDecryptExpand()```, which can be found in ```/Engine/Source/Runtime/Core/Private/Misc/AES.cpp```

```static inline void AesDecryptExpand(FAesExpandedKey* DecryptKey, const uint8* Key)
{
	FAesExpandedKey EncryptKey;
	AesEncryptExpand(&EncryptKey, Key);

	const uint32* EKey = EncryptKey.Key + (4 * AES256_ROUND_COUNT);
	uint32* DKey = DecryptKey->Key;

	DKey[0] = EKey[0];
	DKey[1] = EKey[1];
	DKey[2] = EKey[2];
	DKey[3] = EKey[3];
	DKey += 4;
	EKey -= 4;

	for (int Round = 1; Round < AES256_ROUND_COUNT; Round++)
	{
		DKey[0] = AesDecryptMix(EKey[0]);
		DKey[1] = AesDecryptMix(EKey[1]);
		DKey[2] = AesDecryptMix(EKey[2]);
		DKey[3] = AesDecryptMix(EKey[3]);
		DKey += 4;
		EKey -= 4;
	}

	DKey[0] = EKey[0];
	DKey[1] = EKey[1];
	DKey[2] = EKey[2];
	DKey[3] = EKey[3];
}
```

2. Then you dump the key from the data pointer location ```const uint8* Key``` by reading the memory from that location with a length of ```256```