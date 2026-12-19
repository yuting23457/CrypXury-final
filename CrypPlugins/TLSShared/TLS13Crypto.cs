using System;
using System.Security.Cryptography;

namespace CrypTool.Plugins.TLSShared
{
    public static class TLS13Crypto
    {
        public static int GetHashLength(TLS13HashAlgorithm hashAlgorithm)
        {
            switch (hashAlgorithm)
            {
                case TLS13HashAlgorithm.Sha384:
                    return 48;

                case TLS13HashAlgorithm.Sha256:
                    return 32;

                default:
                    throw new ArgumentOutOfRangeException("hashAlgorithm");
            }
        }

        public static byte[] Hash(byte[] data, TLS13HashAlgorithm hashAlgorithm)
        {
            byte[] safeData = TLSBinary.CopyOrEmpty(data);

            switch (hashAlgorithm)
            {
                case TLS13HashAlgorithm.Sha384:
                    using (SHA384 sha384 = SHA384.Create())
                    {
                        return sha384.ComputeHash(safeData);
                    }

                case TLS13HashAlgorithm.Sha256:
                    using (SHA256 sha256 = SHA256.Create())
                    {
                        return sha256.ComputeHash(safeData);
                    }

                default:
                    throw new ArgumentOutOfRangeException("hashAlgorithm");
            }
        }

        public static byte[] Hmac(
            byte[] key,
            byte[] data,
            TLS13HashAlgorithm hashAlgorithm)
        {
            byte[] safeKey = TLSBinary.CopyOrEmpty(key);
            byte[] safeData = TLSBinary.CopyOrEmpty(data);

            switch (hashAlgorithm)
            {
                case TLS13HashAlgorithm.Sha384:
                    using (HMACSHA384 hmac = new HMACSHA384(safeKey))
                    {
                        return hmac.ComputeHash(safeData);
                    }

                case TLS13HashAlgorithm.Sha256:
                    using (HMACSHA256 hmac = new HMACSHA256(safeKey))
                    {
                        return hmac.ComputeHash(safeData);
                    }

                default:
                    throw new ArgumentOutOfRangeException("hashAlgorithm");
            }
        }
    }
}
