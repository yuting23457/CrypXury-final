using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.ASCON_hash256
{
    // HOWTO: Plugin developer HowTo can be found here: https://github.com/CrypToolProject/CrypTool-2/wiki/Developer-HowTo

    // HOWTO: Change author name, email address, organization and URL.
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    // HOWTO: Change plugin caption (title to appear in CT2) and tooltip.
    // You can (and should) provide a user documentation as XML file and an own icon.
    [PluginInfo("ASCON_hash256", "Subtract one number from another", "ASCON_hash256/userdoc.xml", new[] { "Ascon_Hash256/images/ascon hash.png" })]
    // HOWTO: Change category to one that fits to your plugin. Multiple categories are allowed.
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class ASCON_hash256 : ICrypComponent
    {
        #region Private Variables
        private readonly ASCON_hash256Settings _settings = new ASCON_hash256Settings();

        private string _algorithmInfo;
        private string _inputDataInfo;
        private string _parametersInfo;
        private string _executionResult;
        #endregion

        #region Data Properties

        [PropertyInfo(Direction.InputData, "Message", "Input message to hash (string or byte array)")]
        public object InputMessage
        {
            get; set;
        }

        [PropertyInfo(Direction.OutputData, "Hash (Hex)", "ASCON-Hash256 result as hexadecimal string")]
        public string OutputHash
        {
            get; set;
        }

        [PropertyInfo(
            Direction.OutputData,
            "Algorithm",
            "Algorithm name for AI teaching analysis.")]
        public string AlgorithmInfo
        {
            get => _algorithmInfo;

            private set
            {
                if (_algorithmInfo != value)
                {
                    _algorithmInfo = value;
                    OnPropertyChanged(nameof(AlgorithmInfo));
                }
            }
        }


        [PropertyInfo(
            Direction.OutputData,
            "Input Data",
            "Input data used in the current ASCON-Hash256 execution.")]
        public string InputDataInfo
        {
            get => _inputDataInfo;

            private set
            {
                if (_inputDataInfo != value)
                {
                    _inputDataInfo = value;
                    OnPropertyChanged(nameof(InputDataInfo));
                }
            }
        }


        [PropertyInfo(
            Direction.OutputData,
            "Parameters",
            "Parameters and fixed settings used by the current ASCON-Hash256 template.")]
        public string ParametersInfo
        {
            get => _parametersInfo;

            private set
            {
                if (_parametersInfo != value)
                {
                    _parametersInfo = value;
                    OnPropertyChanged(nameof(ParametersInfo));
                }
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
                if (_executionResult != value)
                {
                    _executionResult = value;
                    OnPropertyChanged(nameof(ExecutionResult));
                }
            }
        }

        #endregion

        #region IPlugin Members

        public ISettings Settings => _settings;
        public UserControl Presentation => null;

        public void Initialize() { }
        public void Dispose() { }
        public void Stop() { }
        public void PreExecution() 
        {
            OutputHash = string.Empty;

            AlgorithmInfo = string.Empty;
            InputDataInfo = string.Empty;
            ParametersInfo = string.Empty;
            ExecutionResult = string.Empty;
        }
        public void PostExecution() { }

        public void Execute()
        {
            ProgressChanged(0, 1);
            try
            {
                if (InputMessage == null)
                {
                    ExecutionResult ="ASCON-Hash256 execution failed: no input message.";

                    GuiLogMessage("No input message provided.", NotificationLevel.Warning);
                    return;
                }

                byte[] messageBytes;

                if (InputMessage is string str)
                {
                    messageBytes = Encoding.UTF8.GetBytes(str);

                    InputDataInfo = str;
                }
                else if (InputMessage is byte[] bytes)
                {
                    messageBytes = bytes;
                    InputDataInfo = $"Hex input: {BytesToHex(bytes)}";
                }
                else
                {
                    ExecutionResult ="ASCON-Hash256 execution failed.";

                    GuiLogMessage("Unsupported input type. Please provide a string or byte array.", NotificationLevel.Error);
                    return;
                }

                // Compute hash
                byte[] digest = new byte[AsconHash.CRYPTO_BYTES];
                int ret = AsconHash.crypto_hash(digest, messageBytes, messageBytes.Length);

                if (ret != 0)
                {
                    ExecutionResult ="ASCON-Hash256 execution failed.";

                    GuiLogMessage("Error computing ASCON hash.", NotificationLevel.Error);
                    return;
                }

                OutputHash = BytesToHex(digest);
                OnPropertyChanged(nameof(OutputHash));
                AlgorithmInfo ="ASCON-Hash256";

                ParametersInfo =
                    $"Digest Length: {AsconHash.CRYPTO_BYTES} bytes (256 bits); " +
                    $"Message Length: {messageBytes.Length} bytes; " +
                    $"Permutation Rounds: 12 (fixed in this template)";

                ExecutionResult =
                    "ASCON-Hash256 output generated successfully.";
                GuiLogMessage($"Hashed message of length {messageBytes.Length} bytes.", NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                ExecutionResult ="ASCON-Hash256 execution failed.";

                GuiLogMessage($"Error: {ex.Message}", NotificationLevel.Error);
            }
            finally
            {
                ProgressChanged(1, 1);
            }
        }

        #endregion

        #region Helper Functions

        private static string BytesToHex(byte[] bytes)
        {
            StringBuilder sb = new StringBuilder(bytes.Length * 2);
            foreach (byte b in bytes)
                sb.AppendFormat("{0:x2}", b);
            return sb.ToString();
        }

        #endregion

        #region ASCON Core Stub

        // You will later replace this with your actual Ascon implementation
        private static class AsconHash
        {
            public const int CRYPTO_BYTES = 32; // 256 bits
            private const ulong IV = 0x00400c0000000100UL; // from spec (0x00000008100cc0002 reversed per endian)

            // === MAIN HASH FUNCTION ===
            public static int crypto_hash(byte[] digest, byte[] msg, int mlen)
            {
                ulong[] S = new ulong[5];

                // Initialization
                S[0] = IV;
                S[1] = 0UL;
                S[2] = 0UL;
                S[3] = 0UL;
                S[4] = 0UL;
                AsconP12(S);

                // Absorbing
                int blockBytes = 8; // 64-bit blocks
                int fullBlocks = mlen / blockBytes;
                int remaining = mlen % blockBytes;

                for (int i = 0; i < fullBlocks; i++)
                {
                    ulong Mi = BytesToUlong(msg, i * blockBytes);
                    S[0] ^= Mi;
                    AsconP12(S);
                }

                // Padding
                ulong lastBlock = 0UL;
                for (int j = 0; j < remaining; j++)
                {
                    lastBlock |= ((ulong)msg[fullBlocks * blockBytes + j]) << (56 - 8 * j);
                }
                lastBlock |= (ulong)0x80 << (8 * remaining); // little-endian
                S[0] ^= lastBlock;
                AsconP12(S);

                // Squeezing
                byte[] outBuf = new byte[CRYPTO_BYTES];
                int outPos = 0;
                for (int i = 0; i < 4; i++)
                {
                    byte[] part = UlongToBytes(S[0]);
                    Array.Copy(part, 0, outBuf, outPos, 8);
                    outPos += 8;
                    if (i < 3)
                        AsconP12(S);
                }

                Array.Copy(outBuf, digest, CRYPTO_BYTES);
                return 0;
            }

            // === PERMUTATION ===
            private static void AsconP12(ulong[] S)
            {
                // Correct round constants for Ascon-Hash256
                ulong[] RC = {
        0xF0UL, 0xE1UL, 0xD2UL, 0xC3UL,
        0xB4UL, 0xA5UL, 0x96UL, 0x87UL,
        0x78UL, 0x69UL, 0x5AUL, 0x4BUL
    };

                for (int round = 0; round < 12; round++)
                {
                    // XOR round constant into S[2]
                    S[2] ^= RC[round];

                    // --- S-box layer ---
                    ulong[] x = (ulong[])S.Clone();
                    x[0] ^= x[4];
                    x[4] ^= x[3];
                    x[2] ^= x[1];

                    ulong t0 = (~x[0]) & x[1];
                    ulong t1 = (~x[1]) & x[2];
                    ulong t2 = (~x[2]) & x[3];
                    ulong t3 = (~x[3]) & x[4];
                    ulong t4 = (~x[4]) & x[0];

                    x[0] ^= t1;
                    x[1] ^= t2;
                    x[2] ^= t3;
                    x[3] ^= t4;
                    x[4] ^= t0;

                    x[1] ^= x[0];
                    x[0] ^= x[4];
                    x[3] ^= x[2];

                    // --- Linear diffusion layer ---
                    S[0] = x[0] ^ RotateRight(x[0], 19) ^ RotateRight(x[0], 28);
                    S[1] = x[1] ^ RotateRight(x[1], 61) ^ RotateRight(x[1], 39);
                    S[2] = x[2] ^ RotateRight(x[2], 1) ^ RotateRight(x[2], 6);
                    S[3] = x[3] ^ RotateRight(x[3], 10) ^ RotateRight(x[3], 17);
                    S[4] = x[4] ^ RotateRight(x[4], 7) ^ RotateRight(x[4], 41);

                    // Optional: dump state for debugging
                    DumpState($"After round {round + 1}", S);
                }
            }

            private static void DumpState(string label, ulong[] S)
            {
                Console.WriteLine($"{label}:");
                for (int i = 0; i < 5; i++)
                    Console.WriteLine($"S{i}: {S[i]:X16}");
                Console.WriteLine();
            }




            // === Utility Functions ===
            private static ulong RotateRight(ulong x, int n) => (x >> n) | (x << (64 - n));

            private static ulong BytesToUlong(byte[] data, int offset)
            {
                ulong result = 0;
                for (int i = 0; i < 8; i++)
                    result |= ((ulong)data[offset + i]) << (8 * i); // little-endian
                return result;
            }

            private static byte[] UlongToBytes(ulong value)
            {
                byte[] result = new byte[8];
                for (int i = 0; i < 8; i++)
                    result[i] = (byte)(value >> (8 * i)); // little-endian
                return result;
            }
        }


            #endregion

            #region Event Handling

            public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        private void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            EventsHelper.GuiLogMessage(OnGuiLogNotificationOccured, this, new GuiLogEventArgs(message, this, logLevel));
        }

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }

        private void ProgressChanged(double value, double max)
        {

            EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max));
        }

        #endregion
    }
}