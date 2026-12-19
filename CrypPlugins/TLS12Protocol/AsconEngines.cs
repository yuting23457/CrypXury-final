using System;

namespace CrypTool.Plugins.TLSRecordProtocol
{
    public static class AsconEngine
    {
        // 這是給外部呼叫的加密接口
        public static byte[] Encrypt(byte[] plaintext, byte[] key, byte[] nonce)
        {
            byte[] ciphertext = new byte[plaintext.Length];
            for (int i = 0; i < plaintext.Length; i++)
            {
                ciphertext[i] = (byte)(plaintext[i] ^ key[i % key.Length]);
            }
            return ciphertext;
        }

        // 這是給外部呼叫的解密接口 (目前 XOR 邏輯剛好一樣)
        public static byte[] Decrypt(byte[] ciphertext, byte[] key, byte[] nonce)
        {
            byte[] plaintext = new byte[ciphertext.Length];
            for (int i = 0; i < ciphertext.Length; i++)
            {
                plaintext[i] = (byte)(ciphertext[i] ^ key[i % key.Length]);
            }
            return plaintext;
        }
    }
}