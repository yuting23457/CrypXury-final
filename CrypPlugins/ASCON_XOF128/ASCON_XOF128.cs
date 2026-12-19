using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.ASCON_XOF128
{
    // HOWTO: Plugin developer HowTo can be found here: https://github.com/CrypToolProject/CrypTool-2/wiki/Developer-HowTo

    // HOWTO: Change author name, email address, organization and URL.
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    // HOWTO: Change plugin caption (title to appear in CT2) and tooltip.
    // You can (and should) provide a user documentation as XML file and an own icon.
    [PluginInfo("ASCON_XOF128", "Subtract one number from another", "ASCON_XOF128/userdoc.xml", new[] { "Ascon_XOF128/images/ascon xof.png" })]
    // HOWTO: Change category to one that fits to your plugin. Multiple categories are allowed.
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class ASCON_XOF128 : ICrypComponent
    {
        private readonly ASCON_XOF128Settings _settings = new ASCON_XOF128Settings();
        private bool _stopRequested;
        private string _algorithmInfo;
        private string _parametersInfo;
        private string _executionResult;

        #region Inputs

        [PropertyInfo(Direction.InputData, "Message (text)", "UTF-8 text to hash.")]
        public string InputText { get; set; }

        #endregion

        #region Outputs

        [PropertyInfo(Direction.OutputData, "Message (echo)", "Echo of the input message.")]
        public string EchoMessage { get; private set; }

        [PropertyInfo(Direction.OutputData, "Message length", "Length of the input message in bytes.")]
        public int MessageLength { get; private set; }

        [PropertyInfo(Direction.OutputData, "Hash size", "Digest size in bytes.")]
        public int HashSize { get; private set; }

        [PropertyInfo(Direction.OutputData, "Hash (hex)", "Digest as hex string.")]
        public string DigestHex { get; private set; }

        [PropertyInfo(Direction.OutputData, "Hash (bytes)", "Digest as raw bytes.")]
        public byte[] DigestBytes { get; private set; }

        [PropertyInfo(
            Direction.OutputData,
            "Algorithm",
            "Algorithm name for AI teaching analysis.")]
        public string AlgorithmInfo
        {
            get => _algorithmInfo;
            private set
            {
                _algorithmInfo = value;
                OnPropertyChanged(nameof(AlgorithmInfo));
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Parameters",
            "Current parameter settings for AI teaching analysis.")]
        public string ParametersInfo
        {
            get => _parametersInfo;
            private set
            {
                _parametersInfo = value;
                OnPropertyChanged(nameof(ParametersInfo));
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Execution Result",
            "Execution status for AI teaching analysis.")]
        public string ExecutionResult
        {
            get => _executionResult;
            private set
            {
                _executionResult = value;
                OnPropertyChanged(nameof(ExecutionResult));
            }
        }

        #endregion

        #region IPlugin Members

        public ISettings Settings => _settings;
        public UserControl Presentation => null;

        public void Initialize() { }
        public void Dispose() { }

        public void PreExecution()
        {
            _stopRequested = false;
            EchoMessage = null;
            DigestHex = null;
            DigestBytes = null;
            MessageLength = 0;
            HashSize = 0;
        }

        public void PostExecution() { }

        public void Stop()
        {
            _stopRequested = true;
        }

        public void Execute()
        {
            try
            {
                ProgressChanged(0, 1);

                string msg = InputText ?? string.Empty;
                byte[] msgBytes;
                if (_settings.HexInput)
                {
                    msgBytes = HexToBytes(InputText);
                }
                else
                {
                    msgBytes = Encoding.UTF8.GetBytes(InputText);
                }

                int mlen = msgBytes.Length;
                int outlen = _settings.OutputLength;

                var digest = new byte[outlen];
                int ret = CryptoHash(digest, msgBytes, mlen, outlen);

                if (ret != 0)
                {
                    ExecutionResult =
                        "Ascon-XOF128 execution failed.";

                    GuiLogMessage(
                        "Ascon-XOF128 hashing failed.",
                        NotificationLevel.Error);

                    ProgressChanged(1, 1);
                    return;
                }

                EchoMessage = msg;
                MessageLength = mlen;
                HashSize = outlen;
                DigestBytes = digest;
                DigestHex = BytesToHex(digest, _settings.UppercaseHex);
                AlgorithmInfo = "Ascon-XOF128";

                ParametersInfo =
                    $"Output Length: {_settings.OutputLength} bytes; " +
                    $"Hex Input: {_settings.HexInput}; " +
                    $"Uppercase Hex: {_settings.UppercaseHex}";
                ExecutionResult =
                    "Ascon-XOF128 output generated successfully.";

                OnPropertyChanged(nameof(EchoMessage));
                OnPropertyChanged(nameof(MessageLength));
                OnPropertyChanged(nameof(HashSize));
                OnPropertyChanged(nameof(DigestBytes));
                OnPropertyChanged(nameof(DigestHex));

                ProgressChanged(1, 1);
            }
            catch (Exception ex)
            {
                ExecutionResult =
                    "Ascon-XOF128 execution failed.";

                GuiLogMessage(
                    $"Exception: {ex.Message}",
                    NotificationLevel.Error);

                ProgressChanged(1, 1);
            }
        }

        #endregion

        #region Helpers

        private static byte[] HexToBytes(string hex)
        {
            hex = hex.Replace(" ", "").Replace("\n", "").Replace("\r", "");
            int len = hex.Length;
            byte[] result = new byte[len / 2];

            for (int i = 0; i < len; i += 2)
                result[i / 2] = Convert.ToByte(hex.Substring(i, 2), 16);

            return result;
        }

        private static string BytesToHex(byte[] bytes, bool upper)
        {
            var sb = new StringBuilder(bytes.Length * 2);

            foreach (var b in bytes)
                sb.Append(b.ToString(upper ? "X2" : "x2"));

            return sb.ToString();
        }

        private static int CryptoHash(
            byte[] digest,
            byte[] msg,
            int mlen,
            int outlen)
        {
            try
            {
                // === Initialization ===
                ulong[] IV = new ulong[]
                {
                    0x00000080000cc003UL, // 64-bit IV
                    0x0000000000000000UL,
                    0x0000000000000000UL,
                    0x0000000000000000UL,
                    0x0000000000000000UL
                };

                ulong[] S = AsconP12(IV);

                // === Absorbing ===
                int fullBlocks = mlen / 8;
                int remaining = mlen % 8;

                for (int i = 0; i < fullBlocks; i++)
                {
                    ulong Mi =
                        BitConverter.ToUInt64(
                            msg,
                            i * 8); // Little-endian

                    S[0] ^= Mi;
                    S = AsconP12(S);
                }

                if (remaining > 0 || mlen == 0)
                {
                    byte[] last = new byte[8];

                    if (remaining > 0)
                    {
                        Array.Copy(
                            msg,
                            fullBlocks * 8,
                            last,
                            0,
                            remaining);
                    }

                    last[remaining] = 0x80;

                    ulong padded =
                        BitConverter.ToUInt64(
                            last,
                            0);

                    S[0] ^= padded;
                    S = AsconP12(S);
                }

                // === Squeezing ===
                int h = (outlen + 7) / 8;
                int produced = 0;

                for (int i = 0; i < h; i++)
                {
                    byte[] outBlock =
                        BitConverter.GetBytes(
                            S[0]); // Little-endian

                    int take =
                        Math.Min(
                            8,
                            outlen - produced);

                    Array.Copy(
                        outBlock,
                        0,
                        digest,
                        produced,
                        take);

                    produced += take;

                    if (i < h - 1)
                        S = AsconP1(S); // Use Ascon-p[1] for squeezing
                }

                return 0;
            }
            catch
            {
                return -1;
            }
        }

        private static ulong PadBlock(byte[] block)
        {
            byte[] padded = new byte[8];

            Array.Copy(
                block,
                0,
                padded,
                0,
                block.Length);

            padded[block.Length] = 0x80;

            return BitConverter.ToUInt64(
                padded,
                0); // Little-endian
        }

        private static ulong[] AsconP12(ulong[] S)
        {
            int[] RC =
            {
                0xf0, 0xe1, 0xd2, 0xc3,
                0xb4, 0xa5, 0x96, 0x87,
                0x78, 0x69, 0x5a, 0x4b
            };

            for (int r = 0; r < 12; r++)
            {
                S[2] ^= (ulong)RC[r];

                ulong x0 = S[0];
                ulong x1 = S[1];
                ulong x2 = S[2];
                ulong x3 = S[3];
                ulong x4 = S[4];

                x0 ^= x4;
                x4 ^= x3;
                x2 ^= x1;

                ulong t0 = ~x0 & x1;
                ulong t1 = ~x1 & x2;
                ulong t2 = ~x2 & x3;
                ulong t3 = ~x3 & x4;
                ulong t4 = ~x4 & x0;

                x0 ^= t1;
                x1 ^= t2;
                x2 ^= t3;
                x3 ^= t4;
                x4 ^= t0;

                x1 ^= x0;
                x0 ^= x4;
                x3 ^= x2;
                x2 = ~x2;

                S[0] =
                    x0 ^
                    Rol(x0, 19) ^
                    Rol(x0, 28);

                S[1] =
                    x1 ^
                    Rol(x1, 61) ^
                    Rol(x1, 39);

                S[2] =
                    x2 ^
                    Rol(x2, 1) ^
                    Rol(x2, 6);

                S[3] =
                    x3 ^
                    Rol(x3, 10) ^
                    Rol(x3, 17);

                S[4] =
                    x4 ^
                    Rol(x4, 7) ^
                    Rol(x4, 41);
            }

            return S;
        }

        private static ulong[] AsconP1(ulong[] S)
        {
            int[] RC = { 0xf0 }; // Single round

            for (int r = 0; r < 1; r++)
            {
                S[2] ^= (ulong)RC[r];

                ulong x0 = S[0];
                ulong x1 = S[1];
                ulong x2 = S[2];
                ulong x3 = S[3];
                ulong x4 = S[4];

                x0 ^= x4;
                x4 ^= x3;
                x2 ^= x1;

                ulong t0 = ~x0 & x1;
                ulong t1 = ~x1 & x2;
                ulong t2 = ~x2 & x3;
                ulong t3 = ~x3 & x4;
                ulong t4 = ~x4 & x0;

                x0 ^= t1;
                x1 ^= t2;
                x2 ^= t3;
                x3 ^= t4;
                x4 ^= t0;

                x1 ^= x0;
                x0 ^= x4;
                x3 ^= x2;
                x2 = ~x2;

                S[0] =
                    x0 ^
                    Rol(x0, 19) ^
                    Rol(x0, 28);

                S[1] =
                    x1 ^
                    Rol(x1, 61) ^
                    Rol(x1, 39);

                S[2] =
                    x2 ^
                    Rol(x2, 1) ^
                    Rol(x2, 6);

                S[3] =
                    x3 ^
                    Rol(x3, 10) ^
                    Rol(x3, 17);

                S[4] =
                    x4 ^
                    Rol(x4, 7) ^
                    Rol(x4, 41);
            }

            return S;
        }

        private static ulong Rol(ulong x, int n)
        {
            return (x << n) |
                   (x >> (64 - n));
        }

        #endregion

        #region Events

        public event StatusChangedEventHandler
            OnPluginStatusChanged;

        public event GuiLogNotificationEventHandler
            OnGuiLogNotificationOccured;

        public event PluginProgressChangedEventHandler
            OnPluginProgressChanged;

        public event PropertyChangedEventHandler
            PropertyChanged;

        private void GuiLogMessage(
            string message,
            NotificationLevel level)
        {
            EventsHelper.GuiLogMessage(
                OnGuiLogNotificationOccured,
                this,
                new GuiLogEventArgs(
                    message,
                    this,
                    level));
        }

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(
                PropertyChanged,
                this,
                new PropertyChangedEventArgs(name));
        }

        private void ProgressChanged(
            double value,
            double max)
        {
            EventsHelper.ProgressChanged(
                OnPluginProgressChanged,
                this,
                new PluginProgressEventArgs(
                    value,
                    max));
        }

        #endregion
    }
}