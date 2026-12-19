using System;
using System.Text;

namespace CrypTool.Plugins.TLSShared
{
    public static class TLS13Hkdf
    {
        private const string Tls13LabelPrefix = "tls13 ";

        public static byte[] Extract(
            byte[] salt,
            byte[] inputKeyingMaterial,
            TLS13HashAlgorithm hashAlgorithm)
        {
            byte[] safeSalt = TLSBinary.CopyOrEmpty(salt);
            if (safeSalt.Length == 0)
            {
                safeSalt = new byte[TLS13Crypto.GetHashLength(hashAlgorithm)];
            }

            return TLS13Crypto.Hmac(
                safeSalt,
                inputKeyingMaterial,
                hashAlgorithm);
        }

        public static byte[] Expand(
            byte[] pseudoRandomKey,
            byte[] info,
            int length,
            TLS13HashAlgorithm hashAlgorithm)
        {
            if (length < 0)
            {
                throw new ArgumentOutOfRangeException("length");
            }

            int hashLength = TLS13Crypto.GetHashLength(hashAlgorithm);
            if (length > 255 * hashLength)
            {
                throw new ArgumentOutOfRangeException("length");
            }

            byte[] safeInfo = TLSBinary.CopyOrEmpty(info);
            byte[] result = new byte[length];
            byte[] previousBlock = new byte[0];
            int generated = 0;
            byte counter = 1;

            while (generated < length)
            {
                byte[] hmacInput = TLSBinary.Concat(
                    previousBlock,
                    safeInfo,
                    new[] { counter });

                previousBlock = TLS13Crypto.Hmac(
                    pseudoRandomKey,
                    hmacInput,
                    hashAlgorithm);

                int toCopy = Math.Min(previousBlock.Length, length - generated);
                Buffer.BlockCopy(previousBlock, 0, result, generated, toCopy);
                generated += toCopy;
                counter++;
            }

            return result;
        }

        public static byte[] ExpandLabel(
            byte[] secret,
            string label,
            byte[] context,
            int length,
            TLS13HashAlgorithm hashAlgorithm)
        {
            byte[] hkdfLabel = EncodeHkdfLabel(label, context, length);

            return Expand(
                secret,
                hkdfLabel,
                length,
                hashAlgorithm);
        }

        public static byte[] EncodeHkdfLabel(
            string label,
            byte[] context,
            int length)
        {
            if (length < 0 || length > 0xFFFF)
            {
                throw new ArgumentOutOfRangeException("length");
            }

            string fullLabel = Tls13LabelPrefix + (label ?? "");
            byte[] labelBytes = Encoding.ASCII.GetBytes(fullLabel);
            byte[] safeContext = TLSBinary.CopyOrEmpty(context);

            if (labelBytes.Length < 7 || labelBytes.Length > 255)
            {
                throw new ArgumentOutOfRangeException("label");
            }

            if (safeContext.Length > 255)
            {
                throw new ArgumentOutOfRangeException("context");
            }

            return TLSBinary.Concat(
                TLSBinary.WriteUInt16(length),
                TLSBinary.EncodeOpaqueVectorUInt8(labelBytes),
                TLSBinary.EncodeOpaqueVectorUInt8(safeContext));
        }

        public static byte[] DeriveSecret(
            byte[] secret,
            string label,
            byte[] transcriptHash,
            TLS13HashAlgorithm hashAlgorithm)
        {
            int hashLength = TLS13Crypto.GetHashLength(hashAlgorithm);

            return ExpandLabel(
                secret,
                label,
                transcriptHash,
                hashLength,
                hashAlgorithm);
        }

        public static byte[] DeriveSecretFromMessages(
            byte[] secret,
            string label,
            byte[] serializedHandshakeMessages,
            TLS13HashAlgorithm hashAlgorithm)
        {
            byte[] transcriptHash = TLS13Crypto.Hash(
                serializedHandshakeMessages,
                hashAlgorithm);

            return DeriveSecret(
                secret,
                label,
                transcriptHash,
                hashAlgorithm);
        }

        public static byte[] ComputeFinishedKey(
            byte[] baseKey,
            TLS13HashAlgorithm hashAlgorithm)
        {
            int hashLength = TLS13Crypto.GetHashLength(hashAlgorithm);

            return ExpandLabel(
                baseKey,
                "finished",
                new byte[0],
                hashLength,
                hashAlgorithm);
        }

        public static byte[] ComputeFinishedVerifyData(
            byte[] baseKey,
            byte[] transcriptHash,
            TLS13HashAlgorithm hashAlgorithm)
        {
            byte[] finishedKey = ComputeFinishedKey(
                baseKey,
                hashAlgorithm);

            return TLS13Crypto.Hmac(
                finishedKey,
                transcriptHash,
                hashAlgorithm);
        }
    }
}
