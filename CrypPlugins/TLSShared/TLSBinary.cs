using System;

namespace CrypTool.Plugins.TLSShared
{
    public static class TLSBinary
    {
        public static byte[] WriteUInt16(int value)
        {
            if (value < 0 || value > 0xFFFF)
            {
                throw new ArgumentOutOfRangeException("value");
            }

            return new[]
            {
                (byte)((value >> 8) & 0xFF),
                (byte)(value & 0xFF)
            };
        }

        public static byte[] WriteUInt24(int value)
        {
            if (value < 0 || value > 0xFFFFFF)
            {
                throw new ArgumentOutOfRangeException("value");
            }

            return new[]
            {
                (byte)((value >> 16) & 0xFF),
                (byte)((value >> 8) & 0xFF),
                (byte)(value & 0xFF)
            };
        }

        public static int ReadUInt16(byte[] data, int offset)
        {
            RequireAvailable(data, offset, 2);

            return (data[offset] << 8) |
                   data[offset + 1];
        }

        public static int ReadUInt24(byte[] data, int offset)
        {
            RequireAvailable(data, offset, 3);

            return (data[offset] << 16) |
                   (data[offset + 1] << 8) |
                   data[offset + 2];
        }

        public static byte[] Concat(params byte[][] arrays)
        {
            if (arrays == null)
            {
                throw new ArgumentNullException("arrays");
            }

            int length = 0;
            for (int i = 0; i < arrays.Length; i++)
            {
                if (arrays[i] != null)
                {
                    length += arrays[i].Length;
                }
            }

            byte[] result = new byte[length];
            int offset = 0;

            for (int i = 0; i < arrays.Length; i++)
            {
                if (arrays[i] == null || arrays[i].Length == 0)
                {
                    continue;
                }

                Buffer.BlockCopy(arrays[i], 0, result, offset, arrays[i].Length);
                offset += arrays[i].Length;
            }

            return result;
        }

        public static byte[] EncodeOpaqueVectorUInt8(byte[] value)
        {
            byte[] safeValue = CopyOrEmpty(value);
            if (safeValue.Length > 0xFF)
            {
                throw new ArgumentOutOfRangeException("value");
            }

            return Concat(new[] { (byte)safeValue.Length }, safeValue);
        }

        public static byte[] EncodeOpaqueVectorUInt16(byte[] value)
        {
            byte[] safeValue = CopyOrEmpty(value);
            if (safeValue.Length > 0xFFFF)
            {
                throw new ArgumentOutOfRangeException("value");
            }

            return Concat(WriteUInt16(safeValue.Length), safeValue);
        }

        public static byte[] EncodeOpaqueVectorUInt24(byte[] value)
        {
            byte[] safeValue = CopyOrEmpty(value);
            if (safeValue.Length > 0xFFFFFF)
            {
                throw new ArgumentOutOfRangeException("value");
            }

            return Concat(WriteUInt24(safeValue.Length), safeValue);
        }

        public static byte[] CopyOrEmpty(byte[] value)
        {
            if (value == null || value.Length == 0)
            {
                return new byte[0];
            }

            byte[] copy = new byte[value.Length];
            Buffer.BlockCopy(value, 0, copy, 0, value.Length);
            return copy;
        }

        private static void RequireAvailable(byte[] data, int offset, int length)
        {
            if (data == null)
            {
                throw new ArgumentNullException("data");
            }

            if (offset < 0 || length < 0 || offset + length > data.Length)
            {
                throw new ArgumentOutOfRangeException("offset");
            }
        }
    }
}
