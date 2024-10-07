# UE 4.0 ‐ 4.27

To dump the AES key from an Unreal Engine 4.0 -> 4.27 game, you can dump it from memory by hooking DecryptData() with MinHook.<br>
1. First you need to hook DecryptData() ```which can be found in 4.27/Engine/Source/Runtime/Core/Private/Misc/AES.cpp```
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

# UE 5.0 -> 5.5

On UE5 we need to dump the key a little differently.
This page will be updated with that information soon.