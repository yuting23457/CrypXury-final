/*
   Copyright CrypTool 2 Team <ct2contact@cryptool.org>

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
*/
using CrypTool.Plugins.TLSShared;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using System;

namespace CrypTool.Plugins.TLS13Record
{
    public sealed class TLS13RecordResult
    {
        public byte[] TLSCiphertextBytes { get; internal set; }
        public byte[] ApplicationDataBytes { get; internal set; }
        public byte[] RecordContentBytes { get; internal set; }
        public int RecoveredInnerContentType { get; internal set; }
        public byte[] TLSInnerPlaintextBytes { get; internal set; }
        public byte[] RecordNonce { get; internal set; }
        public byte[] AuthenticationTag { get; internal set; }
        public byte[] SequenceNumberBytes { get; internal set; }
        public bool AuthenticationVerified { get; internal set; }
        public string RecordSummary { get; internal set; }
        public TLS13CipherSuite CipherSuite { get; internal set; }
        public ulong SequenceNumberUsed { get; internal set; }
        public int PaddingLength { get; internal set; }
    }

    public static class TLS13RecordBuilder
    {
        public const byte AlertContentType = 0x15;
        public const byte ApplicationDataContentType = 0x17;
        public const int HeaderLength = 5;
        public const int AuthenticationTagLength = 16;
        public const int MaximumApplicationDataLength = 16384;
        public const int MaximumEncryptedRecordLength = 16384 + 256;

        public static TLS13RecordResult Build(
            TLS13RecordAction action,
            byte[] inputBytes,
            byte[] applicationKey,
            byte[] applicationIv,
            byte[] handshakeTranscriptThroughServerFinished,
            ulong sequenceNumber,
            int paddingLength)
        {
            return Build(
                action,
                TLS13RecordDirection.ClientToServer,
                TLS13RecordInnerContentType.ApplicationData,
                inputBytes,
                applicationKey,
                applicationIv,
                handshakeTranscriptThroughServerFinished,
                false,
                0,
                sequenceNumber,
                paddingLength);
        }

        public static TLS13RecordResult Build(
            TLS13RecordAction action,
            byte[] inputBytes,
            byte[] applicationKey,
            byte[] applicationIv,
            byte[] handshakeTranscriptThroughServerFinished,
            bool negotiatedCipherSuiteCodeSupplied,
            int negotiatedCipherSuiteCode,
            ulong sequenceNumber,
            int paddingLength)
        {
            return Build(
                action,
                TLS13RecordDirection.ClientToServer,
                TLS13RecordInnerContentType.ApplicationData,
                inputBytes,
                applicationKey,
                applicationIv,
                handshakeTranscriptThroughServerFinished,
                negotiatedCipherSuiteCodeSupplied,
                negotiatedCipherSuiteCode,
                sequenceNumber,
                paddingLength);
        }

        public static TLS13RecordResult Build(
            TLS13RecordAction action,
            TLS13RecordDirection direction,
            byte[] inputBytes,
            byte[] applicationKey,
            byte[] applicationIv,
            byte[] handshakeTranscriptThroughServerFinished,
            bool negotiatedCipherSuiteCodeSupplied,
            int negotiatedCipherSuiteCode,
            ulong sequenceNumber,
            int paddingLength)
        {
            return Build(
                action,
                direction,
                TLS13RecordInnerContentType.ApplicationData,
                inputBytes,
                applicationKey,
                applicationIv,
                handshakeTranscriptThroughServerFinished,
                negotiatedCipherSuiteCodeSupplied,
                negotiatedCipherSuiteCode,
                sequenceNumber,
                paddingLength);
        }

        public static TLS13RecordResult Build(
            TLS13RecordAction action,
            TLS13RecordDirection direction,
            TLS13RecordInnerContentType innerContentType,
            byte[] inputBytes,
            byte[] applicationKey,
            byte[] applicationIv,
            byte[] handshakeTranscriptThroughServerFinished,
            bool negotiatedCipherSuiteCodeSupplied,
            int negotiatedCipherSuiteCode,
            ulong sequenceNumber,
            int paddingLength)
        {
            if (inputBytes == null)
            {
                throw new ArgumentNullException("inputBytes");
            }

            if (applicationKey == null)
            {
                throw new ArgumentNullException("applicationKey");
            }

            if (applicationIv == null)
            {
                throw new ArgumentNullException("applicationIv");
            }

            if (sequenceNumber == ulong.MaxValue)
            {
                throw new InvalidOperationException(
                    "The TLS 1.3 record sequence number is exhausted.");
            }

            TLS13CipherSuite cipherSuite = ResolveCipherSuite(
                handshakeTranscriptThroughServerFinished,
                negotiatedCipherSuiteCodeSupplied,
                negotiatedCipherSuiteCode);
            TLS13CipherSuiteParameters parameters =
                TLS13CipherSuiteInfo.GetParameters(cipherSuite);

            ValidateKeyMaterial(applicationKey, applicationIv, parameters);

            if (action == TLS13RecordAction.Encrypt)
            {
                return Encrypt(
                    inputBytes,
                    applicationKey,
                    applicationIv,
                    sequenceNumber,
                    paddingLength,
                    cipherSuite,
                    parameters,
                    direction,
                    innerContentType);
            }

            if (action == TLS13RecordAction.Decrypt)
            {
                return Decrypt(
                    inputBytes,
                    applicationKey,
                    applicationIv,
                    sequenceNumber,
                    cipherSuite,
                    parameters,
                    direction);
            }

            throw new ArgumentOutOfRangeException("action");
        }

        public static TLS13CipherSuite ResolveCipherSuite(
            byte[] handshakeTranscriptThroughServerFinished,
            bool negotiatedCipherSuiteCodeSupplied,
            int negotiatedCipherSuiteCode)
        {
            bool transcriptSupplied =
                handshakeTranscriptThroughServerFinished != null &&
                handshakeTranscriptThroughServerFinished.Length > 0;
            if (!transcriptSupplied && !negotiatedCipherSuiteCodeSupplied)
            {
                throw new ArgumentException(
                    "A Handshake transcript or negotiated cipher-suite code is required.");
            }

            TLS13CipherSuite transcriptSuite = default(TLS13CipherSuite);
            TLS13CipherSuite codeSuite = default(TLS13CipherSuite);
            if (transcriptSupplied)
            {
                transcriptSuite =
                    TLS13CipherSuiteInfo.ResolveNegotiatedFromTranscript(
                        handshakeTranscriptThroughServerFinished);
            }

            if (negotiatedCipherSuiteCodeSupplied)
            {
                codeSuite = TLS13CipherSuiteInfo.FromCodePoint(
                    negotiatedCipherSuiteCode);
            }

            if (transcriptSupplied && negotiatedCipherSuiteCodeSupplied &&
                transcriptSuite != codeSuite)
            {
                throw new ArgumentException(
                    "The negotiated cipher-suite code does not match the Handshake transcript.");
            }

            return transcriptSupplied ? transcriptSuite : codeSuite;
        }

        private static TLS13RecordResult Encrypt(
            byte[] content,
            byte[] applicationKey,
            byte[] applicationIv,
            ulong sequenceNumber,
            int paddingLength,
            TLS13CipherSuite cipherSuite,
            TLS13CipherSuiteParameters parameters,
            TLS13RecordDirection direction,
            TLS13RecordInnerContentType innerContentType)
        {
            if (content.Length > MaximumApplicationDataLength)
            {
                throw new ArgumentException(
                    "Record content exceeds the TLS 1.3 limit of 16384 bytes.");
            }

            byte contentType = GetContentTypeCode(innerContentType);
            if (contentType == AlertContentType && content.Length == 0)
            {
                throw new ArgumentException(
                    "A TLS 1.3 Alert record must contain a non-empty Alert payload.");
            }

            if (paddingLength < 0)
            {
                throw new ArgumentOutOfRangeException(
                    "paddingLength",
                    "PaddingLength must be non-negative.");
            }

            long innerLength = (long)content.Length + 1L + paddingLength;
            long encryptedRecordLength = innerLength + AuthenticationTagLength;
            if (encryptedRecordLength > MaximumEncryptedRecordLength)
            {
                throw new ArgumentException(
                    "TLSInnerPlaintext plus authentication tag exceeds the TLS 1.3 record limit.");
            }

            byte[] innerPlaintext = new byte[(int)innerLength];
            Buffer.BlockCopy(
                content,
                0,
                innerPlaintext,
                0,
                content.Length);
            innerPlaintext[content.Length] = contentType;

            byte[] header = BuildHeader((int)encryptedRecordLength);
            byte[] sequenceBytes = EncodeSequenceNumber(sequenceNumber);
            byte[] nonce = BuildNonce(applicationIv, sequenceBytes);
            byte[] encrypted = ProcessAesGcm(
                true,
                applicationKey,
                nonce,
                header,
                innerPlaintext);

            if (encrypted.Length != encryptedRecordLength)
            {
                throw new InvalidOperationException(
                    "AES-GCM produced an unexpected TLSCiphertext length.");
            }

            byte[] tag = Slice(
                encrypted,
                encrypted.Length - AuthenticationTagLength,
                AuthenticationTagLength);
            byte[] tlsCiphertext = TLSBinary.Concat(header, encrypted);

            return CreateResult(
                tlsCiphertext,
                contentType == ApplicationDataContentType
                    ? content
                    : new byte[0],
                content,
                contentType,
                innerPlaintext,
                nonce,
                tag,
                sequenceBytes,
                true,
                cipherSuite,
                parameters,
                sequenceNumber,
                paddingLength,
                TLS13RecordAction.Encrypt,
                direction);
        }

        private static TLS13RecordResult Decrypt(
            byte[] tlsCiphertext,
            byte[] applicationKey,
            byte[] applicationIv,
            ulong sequenceNumber,
            TLS13CipherSuite cipherSuite,
            TLS13CipherSuiteParameters parameters,
            TLS13RecordDirection direction)
        {
            if (tlsCiphertext.Length <
                HeaderLength + AuthenticationTagLength + 1)
            {
                throw new ArgumentException(
                    "TLSCiphertext is truncated or too short.");
            }

            byte[] header = Slice(tlsCiphertext, 0, HeaderLength);
            if (header[0] != ApplicationDataContentType)
            {
                throw new ArgumentException(
                    "TLSCiphertext outer content type must be application_data (0x17).");
            }

            if (TLSBinary.ReadUInt16(header, 1) != TLS13Constants.LegacyVersion)
            {
                throw new ArgumentException(
                    "TLSCiphertext legacy_record_version must be 0x0303.");
            }

            int encryptedRecordLength = TLSBinary.ReadUInt16(header, 3);
            if (encryptedRecordLength != tlsCiphertext.Length - HeaderLength)
            {
                throw new ArgumentException(
                    "TLSCiphertext length does not match the complete record.");
            }

            if (encryptedRecordLength > MaximumEncryptedRecordLength)
            {
                throw new ArgumentException(
                    "TLSCiphertext exceeds the TLS 1.3 encrypted record limit.");
            }

            if (encryptedRecordLength < AuthenticationTagLength + 1)
            {
                throw new ArgumentException(
                    "TLSCiphertext does not contain an encrypted content type and authentication tag.");
            }

            byte[] encrypted = Slice(
                tlsCiphertext,
                HeaderLength,
                encryptedRecordLength);
            byte[] tag = Slice(
                encrypted,
                encrypted.Length - AuthenticationTagLength,
                AuthenticationTagLength);
            byte[] sequenceBytes = EncodeSequenceNumber(sequenceNumber);
            byte[] nonce = BuildNonce(applicationIv, sequenceBytes);
            byte[] innerPlaintext;

            try
            {
                innerPlaintext = ProcessAesGcm(
                    false,
                    applicationKey,
                    nonce,
                    header,
                    encrypted);
            }
            catch (InvalidCipherTextException ex)
            {
                throw new ArgumentException(
                    "TLSCiphertext authentication failed.",
                    ex);
            }

            int contentTypeIndex = innerPlaintext.Length - 1;
            while (contentTypeIndex >= 0 && innerPlaintext[contentTypeIndex] == 0)
            {
                contentTypeIndex--;
            }

            if (contentTypeIndex < 0)
            {
                throw new ArgumentException(
                    "TLSInnerPlaintext does not contain an inner content type.");
            }

            byte recoveredContentType = innerPlaintext[contentTypeIndex];
            if (recoveredContentType != ApplicationDataContentType &&
                recoveredContentType != AlertContentType)
            {
                throw new ArgumentException(
                    "TLSInnerPlaintext inner content type must be " +
                    "application_data (0x17) or alert (0x15).");
            }

            int contentLength = contentTypeIndex;
            if (contentLength > MaximumApplicationDataLength)
            {
                throw new ArgumentException(
                    "Recovered record content exceeds the TLS 1.3 limit of 16384 bytes.");
            }

            if (recoveredContentType == AlertContentType && contentLength == 0)
            {
                throw new ArgumentException(
                    "A TLS 1.3 Alert record must contain a non-empty Alert payload.");
            }

            int paddingLength = innerPlaintext.Length - contentTypeIndex - 1;
            byte[] content = Slice(
                innerPlaintext,
                0,
                contentLength);
            byte[] applicationData =
                recoveredContentType == ApplicationDataContentType
                    ? content
                    : new byte[0];

            return CreateResult(
                tlsCiphertext,
                applicationData,
                content,
                recoveredContentType,
                innerPlaintext,
                nonce,
                tag,
                sequenceBytes,
                true,
                cipherSuite,
                parameters,
                sequenceNumber,
                paddingLength,
                TLS13RecordAction.Decrypt,
                direction);
        }

        private static TLS13RecordResult CreateResult(
            byte[] tlsCiphertext,
            byte[] applicationData,
            byte[] recordContent,
            byte recoveredInnerContentType,
            byte[] innerPlaintext,
            byte[] nonce,
            byte[] tag,
            byte[] sequenceBytes,
            bool authenticationVerified,
            TLS13CipherSuite cipherSuite,
            TLS13CipherSuiteParameters parameters,
            ulong sequenceNumber,
            int paddingLength,
            TLS13RecordAction action,
            TLS13RecordDirection direction)
        {
            return new TLS13RecordResult
            {
                TLSCiphertextBytes = TLSBinary.CopyOrEmpty(tlsCiphertext),
                ApplicationDataBytes = TLSBinary.CopyOrEmpty(applicationData),
                RecordContentBytes = TLSBinary.CopyOrEmpty(recordContent),
                RecoveredInnerContentType = recoveredInnerContentType,
                TLSInnerPlaintextBytes = TLSBinary.CopyOrEmpty(innerPlaintext),
                RecordNonce = TLSBinary.CopyOrEmpty(nonce),
                AuthenticationTag = TLSBinary.CopyOrEmpty(tag),
                SequenceNumberBytes = TLSBinary.CopyOrEmpty(sequenceBytes),
                AuthenticationVerified = authenticationVerified,
                CipherSuite = cipherSuite,
                SequenceNumberUsed = sequenceNumber,
                PaddingLength = paddingLength,
                RecordSummary = BuildSummary(
                    action,
                    direction,
                    parameters,
                    recordContent.Length,
                    paddingLength,
                    innerPlaintext.Length,
                    sequenceNumber,
                    nonce,
                    tlsCiphertext.Length,
                    tag,
                    authenticationVerified,
                    recoveredInnerContentType)
            };
        }

        private static byte GetContentTypeCode(
            TLS13RecordInnerContentType innerContentType)
        {
            switch (innerContentType)
            {
                case TLS13RecordInnerContentType.ApplicationData:
                    return ApplicationDataContentType;

                case TLS13RecordInnerContentType.Alert:
                    return AlertContentType;

                default:
                    throw new ArgumentOutOfRangeException("innerContentType");
            }
        }

        private static void ValidateKeyMaterial(
            byte[] applicationKey,
            byte[] applicationIv,
            TLS13CipherSuiteParameters parameters)
        {
            if (parameters.AeadAlgorithm != "AES-GCM")
            {
                throw new ArgumentException(
                    "The negotiated cipher suite is not supported by TLS13Record.");
            }

            if (applicationKey.Length != parameters.KeyLength)
            {
                throw new ArgumentException(
                    "ApplicationKey must be exactly " +
                    parameters.KeyLength +
                    " bytes for " +
                    parameters.Name +
                    ".");
            }

            if (applicationIv.Length != 12 ||
                applicationIv.Length != parameters.IvLength)
            {
                throw new ArgumentException(
                    "ApplicationIV must be exactly 12 bytes.");
            }
        }

        private static byte[] BuildHeader(int encryptedRecordLength)
        {
            if (encryptedRecordLength < 0 || encryptedRecordLength > 0xFFFF)
            {
                throw new ArgumentOutOfRangeException("encryptedRecordLength");
            }

            byte[] length = TLSBinary.WriteUInt16(encryptedRecordLength);
            return new[]
            {
                ApplicationDataContentType,
                (byte)(TLS13Constants.LegacyVersion >> 8),
                (byte)(TLS13Constants.LegacyVersion & 0xFF),
                length[0],
                length[1]
            };
        }

        private static byte[] EncodeSequenceNumber(ulong sequenceNumber)
        {
            byte[] result = new byte[8];
            for (int index = result.Length - 1; index >= 0; index--)
            {
                result[index] = (byte)sequenceNumber;
                sequenceNumber >>= 8;
            }

            return result;
        }

        private static byte[] BuildNonce(byte[] applicationIv, byte[] sequenceBytes)
        {
            byte[] nonce = TLSBinary.CopyOrEmpty(applicationIv);
            int offset = nonce.Length - sequenceBytes.Length;
            for (int index = 0; index < sequenceBytes.Length; index++)
            {
                nonce[offset + index] ^= sequenceBytes[index];
            }

            return nonce;
        }

        private static byte[] ProcessAesGcm(
            bool forEncryption,
            byte[] key,
            byte[] nonce,
            byte[] aad,
            byte[] input)
        {
            GcmBlockCipher cipher = new GcmBlockCipher(new AesEngine());
            AeadParameters parameters = new AeadParameters(
                new KeyParameter(key),
                AuthenticationTagLength * 8,
                nonce,
                aad);
            cipher.Init(forEncryption, parameters);

            byte[] output = new byte[cipher.GetOutputSize(input.Length)];
            int outputLength = cipher.ProcessBytes(
                input,
                0,
                input.Length,
                output,
                0);
            outputLength += cipher.DoFinal(output, outputLength);

            if (outputLength == output.Length)
            {
                return output;
            }

            return Slice(output, 0, outputLength);
        }

        private static string BuildSummary(
            TLS13RecordAction action,
            TLS13RecordDirection direction,
            TLS13CipherSuiteParameters parameters,
            int recordContentLength,
            int paddingLength,
            int innerPlaintextLength,
            ulong sequenceNumber,
            byte[] nonce,
            int tlsCiphertextLength,
            byte[] tag,
            bool authenticationVerified,
            byte innerContentType)
        {
            string contentTypeName =
                innerContentType == AlertContentType
                    ? "alert"
                    : "application_data";
            return "TLS 1.3 Record" + Environment.NewLine +
                "Action: " + action + Environment.NewLine +
                "Direction: " + FormatDirection(direction) + Environment.NewLine +
                "Cipher suite: " + parameters.Name + " (0x" +
                parameters.CodePoint.ToString("X4") + ")" + Environment.NewLine +
                "AEAD: " + FormatAead(parameters) + Environment.NewLine +
                "Selected key length: " + (parameters.KeyLength * 8) + " bits" + Environment.NewLine +
                "IV length: " + (parameters.IvLength * 8) + " bits" + Environment.NewLine +
                "Record content length: " + recordContentLength + " bytes" + Environment.NewLine +
                "Padding Length: " + paddingLength + " bytes" + Environment.NewLine +
                "TLSInnerPlaintext length: " + innerPlaintextLength + " bytes" + Environment.NewLine +
                "Sequence number: " + sequenceNumber + Environment.NewLine +
                "Nonce: " + ToHex(nonce) + Environment.NewLine +
                "Outer content type: application_data (0x17)" + Environment.NewLine +
                "Inner content type: " + contentTypeName + " (0x" +
                    innerContentType.ToString("X2") + ")" + Environment.NewLine +
                "legacy_record_version: 0x0303" + Environment.NewLine +
                "TLSCiphertext length: " + tlsCiphertextLength + " bytes" + Environment.NewLine +
                "Authentication tag: " + ToHex(tag) + Environment.NewLine +
                (action == TLS13RecordAction.Decrypt
                    ? "Authentication result: " +
                        (authenticationVerified ? "PASS" : "FAIL")
                    : "Authentication result: record generated");
        }

        private static string FormatDirection(TLS13RecordDirection direction)
        {
            return direction == TLS13RecordDirection.ClientToServer
                ? "Client -> Server"
                : "Server -> Client";
        }

        private static string FormatAead(
            TLS13CipherSuiteParameters parameters)
        {
            switch (parameters.CipherSuite)
            {
                case TLS13CipherSuite.TlsAes128GcmSha256:
                    return "AES-128-GCM";

                case TLS13CipherSuite.TlsAes256GcmSha384:
                    return "AES-256-GCM";

                default:
                    return parameters.AeadAlgorithm;
            }
        }

        private static string ToHex(byte[] value)
        {
            return BitConverter.ToString(value).Replace("-", "");
        }

        private static byte[] Slice(byte[] value, int offset, int length)
        {
            byte[] result = new byte[length];
            if (length > 0)
            {
                Buffer.BlockCopy(value, offset, result, 0, length);
            }

            return result;
        }
    }
}
