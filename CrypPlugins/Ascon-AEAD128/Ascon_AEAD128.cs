using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.Windows.Controls;
using System.Security.Cryptography;

namespace CrypTool.Plugins.ASCON_AEAD
{
    // HOWTO: Plugin developer HowTo can be found here: https://github.com/CrypToolProject/CrypTool-2/wiki/Developer-HowTo

    // HOWTO: Change author name, email address, organization and URL.
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    // HOWTO: Change plugin caption (title to appear in CT2) and tooltip.
    // You can (and should) provide a user documentation as XML file and an own icon.
    [PluginInfo("ASCON_AEAD", "Subtract one number from another", "ASCON_AEAD/userdoc.xml", new[] { "Ascon-AEAD128/Images/ascon aead logo.png" })]
    // HOWTO: Change category to one that fits to your plugin. Multiple categories are allowed.
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class ASCON_AEAD : ICrypComponent
    {
        #region Private Variables

        private readonly ASCON_AEADSettings _settings = new ASCON_AEADSettings();
        private byte[] _key;
        private byte[] _nonce;
        private byte[] _associatedData;
        private byte[] _plaintext;
        private byte[] _originalPlaintext;
        private byte[] _ciphertext;
        private byte[] _decryptedText;
        private byte[] _tag;
       
        // AI teaching information
        private string _algorithmInfo;
        private string _inputDataInfo;
        private string _parametersInfo;
        private string _outputDataInfo;
        private string _executionResult;

        // ASCON Constants
        private const int ASCON_128_KEY_SIZE = 16;
        private const int ASCON_128_NONCE_SIZE = 16;
        private const int ASCON_128_TAG_SIZE = 16;
        private const int ASCON_RATE = 8;
        private const int ASCON_ROUNDS = 12;
        #endregion

        #region Data Properties

        // Property for Key
        [PropertyInfo(Direction.InputData, "Key", "Encryption/Decryption key (16 bytes for ASCON-128)")]
        public byte[] Key
        {
            get => _key;
            set
            {
                _key = value;
                OnPropertyChanged("Key");
            }
        }

        // Property for Nonce
        [PropertyInfo(Direction.InputData, "Nonce", "Nonce for encryption (16 bytes)")]
        public byte[] Nonce
        {
            get => _nonce;
            set
            {
                _nonce = value;
                OnPropertyChanged("Nonce");
            }
        }



        [PropertyInfo(Direction.InputData, "Associated Data", "Additional authenticated data")]
        public byte[] AssociatedData
        {
            get => _associatedData;
            set
            {
                _associatedData = value;
                OnPropertyChanged("AssociatedData");
            }
        }

        [PropertyInfo(Direction.InputData, "Plaintext", "Text to be encrypted")]
        public byte[] Plaintext
        {
            get => _plaintext;
            set
            {
                _plaintext = value;
                OnPropertyChanged("Plaintext");
            }
        }

        [PropertyInfo(
            Direction.InputData,
            "Original Plaintext",
            "Original plaintext used in the encryption stage for AI teaching purposes.")]
        public byte[] OriginalPlaintext
        {
            get => _originalPlaintext;
            set
            {
                _originalPlaintext = value;
                OnPropertyChanged(nameof(OriginalPlaintext));
            }
        }

        [PropertyInfo(Direction.InputData, "Ciphertext", "Text to be decrypted")]
        public byte[] Ciphertext
        {
            get => _ciphertext;
            set
            {
                _ciphertext = value;
                OnPropertyChanged("Ciphertext");
            }
        }

        [PropertyInfo(Direction.InputData, "Tag", "Authentication tag for decryption")]
        public byte[] Tag
        {
            get => _tag;
            set
            {
                _tag = value;
                OnPropertyChanged("Tag");
            }
        }

        [PropertyInfo(Direction.OutputData, "Ciphertext Output", "Encrypted output")]
        public byte[] CiphertextOutput
        {
            get;
            set;
        }

        [PropertyInfo(Direction.OutputData, "Decrypted Text", "Decrypted plaintext")]
        public byte[] DecryptedText
        {
            get;
            set;
        }

        [PropertyInfo(Direction.OutputData, "Tag Output", "Generated authentication tag")]
        public byte[] TagOutput
        {
            get;
            set;
        }

        [PropertyInfo(Direction.OutputData, "Status", "Operation status message")]
        public string Status
        {
            get;
            set;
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
            "Input information used in the current ASCON-AEAD execution.")]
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
            "Parameters used in the current ASCON-AEAD execution.")]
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
            "Output Data",
            "Output information generated by ASCON-AEAD.")]
        public string OutputDataInfo
        {
            get => _outputDataInfo;
            private set
            {
                if (_outputDataInfo != value)
                {
                    _outputDataInfo = value;
                    OnPropertyChanged(nameof(OutputDataInfo));
                }
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Execution Result",
            "Execution result for AI teaching analysis.")]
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

        public void PreExecution()
        {
            // Reset outputs
            CiphertextOutput = null;
            DecryptedText = null;
            TagOutput = null;
            Status = "Ready";

            // Reset AI teaching outputs
            AlgorithmInfo = string.Empty;
            InputDataInfo = string.Empty;
            ParametersInfo = string.Empty;
            OutputDataInfo = string.Empty;
            ExecutionResult = string.Empty;
        }

        public void Execute()
        {
            ProgressChanged(0, 1);

            try
            {
                // Now proceed based on mode
                if (_settings.OperationMode == ASCON_AEADSettings.Operation.Encrypt)
                {
                    ExecuteEncryption();
                }
                else
                {
                    ExecuteDecryption();
                }
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error: {ex.Message}", NotificationLevel.Error);
                Status = $"Error: {ex.Message}";
                OnPropertyChanged(nameof(Status));
            }

            ProgressChanged(1, 1);
        }

        private string BytesToHex(byte[] data)
        {
            if (data == null || data.Length == 0)
            {
                return "(empty)";
            }

            return BitConverter.ToString(data).Replace("-", "");
        }


        private void ExecuteEncryption()
        {

            // Encrypt using ASCON
            byte[] ciphertext = new byte[Plaintext.Length];
            byte[] tag = new byte[ASCON_128_TAG_SIZE];

            int result = ASCON_Encrypt(
                ciphertext, tag,
                Plaintext, Plaintext.Length,
                AssociatedData, AssociatedData?.Length ?? 0,
                Nonce, Key
            );

            if (result != 0)
            {
                throw new Exception("ASCON encryption failed");
            }

            // Set outputs
            CiphertextOutput = ciphertext;
            TagOutput = tag;
            Status = "Encryption successful";

            OnPropertyChanged("CiphertextOutput");
            OnPropertyChanged("TagOutput");
            OnPropertyChanged("Status");

            // ===== AI teaching information =====

            AlgorithmInfo = "ASCON-AEAD128";

            InputDataInfo =
                $"Mode: Encryption; " +
                $"Plaintext (Hex): {BytesToHex(Plaintext)}; " +
                $"Associated Data (Hex): {BytesToHex(AssociatedData)}";

            ParametersInfo =
                $"Operation Mode: Encrypt; " +
                $"Key Size: {ASCON_128_KEY_SIZE} bytes (128 bits); " +
                $"Nonce Size: {ASCON_128_NONCE_SIZE} bytes (128 bits); " +
                $"Tag Size: {ASCON_128_TAG_SIZE} bytes (128 bits); " +
                $"Rate: {ASCON_RATE} bytes; " +
                $"Rounds: {ASCON_ROUNDS}";

            OutputDataInfo =
                $"Ciphertext (Hex): {BytesToHex(ciphertext)}; " +
                $"Authentication Tag (Hex): {BytesToHex(tag)}";

            ExecutionResult =
                "ASCON-AEAD128 encryption completed successfully.";

            GuiLogMessage("ASCON encryption completed successfully", NotificationLevel.Info);
        }

        private void ExecuteDecryption()
        {

            // Decrypt using ASCON
            byte[] decrypted = new byte[Ciphertext.Length];

            int result = ASCON_Decrypt(
                decrypted,
                Ciphertext, Ciphertext.Length,
                Tag,
                AssociatedData, AssociatedData?.Length ?? 0,
                Nonce, Key
            );

            if (result != 0)
            {
                Status = "Decryption failed - authentication error";

                AlgorithmInfo ="ASCON-AEAD128";

                InputDataInfo =
                    $"Template Flow: Encryption followed by Decryption; " +
                    $"Original Plaintext before Encryption (Hex): {BytesToHex(OriginalPlaintext)}; " +
                    $"Ciphertext from Encryption (Hex): {BytesToHex(Ciphertext)}; " +
                    $"Associated Data (Hex): {BytesToHex(AssociatedData)}; " +
                    $"Authentication Tag from Encryption (Hex): {BytesToHex(Tag)}";

                ParametersInfo =
                    $"Template Operations: Encrypt and Decrypt; " +
                    $"Key Size: {ASCON_128_KEY_SIZE} bytes (128 bits); " +
                    $"Nonce Size: {ASCON_128_NONCE_SIZE} bytes (128 bits); " +
                    $"Tag Size: {ASCON_128_TAG_SIZE} bytes (128 bits); " +
                    $"Rate: {ASCON_RATE} bytes; " +
                    $"Permutation Rounds: {ASCON_ROUNDS}";

                OutputDataInfo =
                    "No plaintext output because authentication failed.";

                ExecutionResult =
                    "ASCON-AEAD128 decryption failed because authentication tag verification failed.";

                OnPropertyChanged(nameof(Status));
                GuiLogMessage("ASCON decryption failed: Authentication tag verification failed", NotificationLevel.Warning);
                
                return;
            }

            // Set outputs
            DecryptedText = decrypted;
            Status = "Decryption successful";

            OnPropertyChanged("DecryptedText");
            OnPropertyChanged("Status");

            // ===== AI teaching information =====

            AlgorithmInfo = "ASCON-AEAD128";

            InputDataInfo =
                $"Template Flow: Encryption followed by Decryption; " +
                $"Original Plaintext before Encryption (Hex): {BytesToHex(OriginalPlaintext)}; " +
                $"Ciphertext from Encryption (Hex): {BytesToHex(Ciphertext)}; " +
                $"Associated Data (Hex): {BytesToHex(AssociatedData)}; " +
                $"Authentication Tag from Encryption (Hex): {BytesToHex(Tag)}";

            ParametersInfo =
                 $"Template Operations: Encrypt and Decrypt; " +
                 $"Key Size: {ASCON_128_KEY_SIZE} bytes (128 bits); " +
                 $"Nonce Size: {ASCON_128_NONCE_SIZE} bytes (128 bits); " +
                 $"Tag Size: {ASCON_128_TAG_SIZE} bytes (128 bits); " +
                 $"Rate: {ASCON_RATE} bytes; " +
                 $"Permutation Rounds: {ASCON_ROUNDS}";

            OutputDataInfo =
                $"Encryption Output - Ciphertext (Hex): {BytesToHex(Ciphertext)}; " +
                $"Encryption Output - Authentication Tag (Hex): {BytesToHex(Tag)}; " +
                $"Decryption Output - Plaintext (Hex): {BytesToHex(decrypted)}";


            ExecutionResult =
                "ASCON-AEAD128 encryption produced ciphertext and an authentication tag, " +
                "and the subsequent decryption and authentication completed successfully.";

            GuiLogMessage("ASCON decryption completed successfully", NotificationLevel.Info);
            GuiLogMessage("Expected tag: " + BitConverter.ToString(Tag), NotificationLevel.Debug);

        }

        public void PostExecution()
        {
        }

        public void Stop()
        {
        }

        public void Initialize()
        {
        }

        public void Dispose()
        {
        }

        #endregion

        #region ASCON Algorithm Implementation

        private int ASCON_Encrypt(
    byte[] ciphertext, byte[] tag,
    byte[] plaintext, int plaintextLength,
    byte[] associatedData, int associatedDataLength,
    byte[] nonce, byte[] key)
        {
            try
            {
                ulong[] state = new ulong[5];

                // Initialization vector from spec
                state[0] = 0x0000000c000000c0UL;
                state[1] = BytesToUInt64(key, 0);
                state[2] = BytesToUInt64(key, 8);
                state[3] = BytesToUInt64(nonce, 0);
                state[4] = BytesToUInt64(nonce, 8);

                Permutation(state, 12);

                state[3] ^= BytesToUInt64(key, 0);
                state[4] ^= BytesToUInt64(key, 8);

                // Process associated data
                if (associatedDataLength > 0)
                {
                    ProcessAssociatedData(state, associatedData, associatedDataLength);
                }

                // Domain separation
                state[4] ^= 1UL;

                // Process plaintext
                ProcessPlaintext(state, ciphertext, plaintext, plaintextLength, true);

                // Finalization
                Finalize(state, tag, key);

                return 0;
            }
            catch
            {
                return -1;
            }
        }


        private int ASCON_Decrypt(
    byte[] plaintext,
    byte[] ciphertext, int ciphertextLength,
    byte[] expectedTag,
    byte[] associatedData, int associatedDataLength,
    byte[] nonce, byte[] key)
        {
            try
            {
                ulong[] state = new ulong[5];

                // Initialization vector from spec
                state[0] = 0x0000000c000000c0UL;
                state[1] = BytesToUInt64(key, 0);
                state[2] = BytesToUInt64(key, 8);
                state[3] = BytesToUInt64(nonce, 0);
                state[4] = BytesToUInt64(nonce, 8);

                Permutation(state, 12);

                state[3] ^= BytesToUInt64(key, 0);
                state[4] ^= BytesToUInt64(key, 8);

                // Process associated data
                if (associatedDataLength > 0)
                {
                    ProcessAssociatedData(state, associatedData, associatedDataLength);
                }

                // Domain separation
                state[4] ^= 1UL;

                // Process ciphertext
                ProcessPlaintext(state, plaintext, ciphertext, ciphertextLength, false);

                // Finalization
                byte[] computedTag = new byte[ASCON_128_TAG_SIZE];
                Finalize(state, computedTag, key);

                // Log both tags before comparison
                GuiLogMessage("Expected tag: " + BitConverter.ToString(expectedTag), NotificationLevel.Debug);
                GuiLogMessage("Computed tag: " + BitConverter.ToString(computedTag), NotificationLevel.Debug);

                // Tag verification
                if (!ConstantTimeCompare(computedTag, expectedTag))
                {
                    return -1;
                }


                return 0;
            }
            catch
            {
                return -1;
            }
        }


        private ulong[] InitializeState(byte[] key, byte[] nonce)
        {
            ulong[] state = new ulong[5];

            // Split key and nonce into 64-bit words
            ulong K0 = BytesToUInt64(key, 0);
            ulong K1 = BytesToUInt64(key, 8);
            ulong N0 = BytesToUInt64(nonce, 0);
            ulong N1 = BytesToUInt64(nonce, 8);

            // Initialization vector for Ascon-AEAD128: 0x0000000c000000c00000000000000000
            // Spread across state[0] and state[1]
            state[0] = 0x0000000c000000c0UL;
            state[1] = 0x0000000000000000UL;

            // Load key and nonce into state
            state[2] = K0;
            state[3] = K1;
            state[4] = N0; // N1 is not used in this 320-bit state version

            // Apply initial permutation
            Permutation(state, 12);

            // XOR key again into state[3] and state[4]
            state[3] ^= K0;
            state[4] ^= K1;

            return state;
        }


        private void ProcessAssociatedData(ulong[] state, byte[] data, int length)
        {
            if (length == 0)
                return;

            int offset = 0;
            while (length >= ASCON_RATE)
            {
                ulong Ai = BytesToUInt64(data, offset);
                state[0] ^= Ai;
                Permutation(state, 8);
                offset += ASCON_RATE;
                length -= ASCON_RATE;
            }

            // Padding for last block
            ulong last = 0;
            for (int i = 0; i < length; i++)
            {
                last |= (ulong)data[offset + i] << (56 - 8 * i);
            }
            last |= 0x80UL << (56 - 8 * length);
            state[0] ^= last;

            Permutation(state, 8);

            // Domain separation
            state[4] ^= 1UL;
        }


        private void ProcessPlaintext(ulong[] state, byte[] output, byte[] input, int length, bool encrypt)
        {
            int offset = 0;

            if (encrypt)
            {
                while (length >= ASCON_RATE)
                {
                    state[0] ^= BytesToUInt64(input, offset);
                    UInt64ToBytes(state[0], output, offset);
                    Permutation(state, 8);
                    offset += ASCON_RATE;
                    length -= ASCON_RATE;
                }

                // Final partial block
                // Final partial block
                ulong cLast = BytesToUInt64(input, offset, length);
                ulong pLast = state[0] ^ cLast;
                UInt64ToBytes(pLast, output, offset, length);
                state[0] ^= cLast;
                state[0] ^= 0x80UL << (56 - 8 * length);

            }
            else
            {
                while (length >= ASCON_RATE)
                {
                    ulong Ci = BytesToUInt64(input, offset);
                    ulong Pi = state[0] ^ Ci;
                    UInt64ToBytes(Pi, output, offset);
                    state[0] = Ci;
                    Permutation(state, 8);
                    offset += ASCON_RATE;
                    length -= ASCON_RATE;
                }

                // Final partial block
                ulong cLast = BytesToUInt64(input, offset, length);
                ulong pLast = state[0] ^ cLast;
                UInt64ToBytes(pLast, output, offset, length);
                state[0] ^= cLast;
                state[0] ^= 0x80UL << (56 - 8 * length);
            }
        }


        private void Finalize(ulong[] state, byte[] tag, byte[] key)
        {
            ulong K0 = BytesToUInt64(key, 0);
            ulong K1 = BytesToUInt64(key, 8);

            // XOR key into state
            state[1] ^= K0;
            state[2] ^= K1;

            Permutation(state, 12);

            // Final XOR
            state[3] ^= K0;
            state[4] ^= K1;

            // Extract tag
            UInt64ToBytes(state[3], tag, 0);
            UInt64ToBytes(state[4], tag, 8);
        }


        private void Permutation(ulong[] x, int rounds)
        {
            ulong[] RC = {
        0x0f0e0d0c0b0a0908UL,
        0x0706050403020100UL,
        0x1716151413121110UL,
        0x1f1e1d1c1b1a1918UL,
        0x2f2e2d2c2b2a2928UL,
        0x3736353433323130UL,
        0x4746454443424140UL,
        0x4f4e4d4c4b4a4948UL,
        0x5f5e5d5c5b5a5958UL,
        0x6766656463626160UL,
        0x7776757473727170UL,
        0x7f7e7d7c7b7a7978UL
    };

            for (int r = 12 - rounds; r < 12; r++)
            {
                // Add round constant
                x[2] ^= RC[r];

                // Substitution layer (S-box)
                x[0] ^= x[4]; x[4] ^= x[3]; x[2] ^= x[1];
                ulong t0 = ~x[0] & x[1];
                ulong t1 = ~x[1] & x[2];
                ulong t2 = ~x[2] & x[3];
                ulong t3 = ~x[3] & x[4];
                ulong t4 = ~x[4] & x[0];
                x[0] ^= t1; x[1] ^= t2; x[2] ^= t3; x[3] ^= t4; x[4] ^= t0;
                x[1] ^= x[0]; x[0] ^= x[4]; x[3] ^= x[2]; x[2] = ~x[2];

                // Linear diffusion layer
                x[0] ^= ROTR(x[0], 19) ^ ROTR(x[0], 28);
                x[1] ^= ROTR(x[1], 61) ^ ROTR(x[1], 39);
                x[2] ^= ROTR(x[2], 1) ^ ROTR(x[2], 6);
                x[3] ^= ROTR(x[3], 10) ^ ROTR(x[3], 17);
                x[4] ^= ROTR(x[4], 7) ^ ROTR(x[4], 41);
            }
        }

        private ulong ROTR(ulong x, int n)
        {
            return (x >> n) | (x << (64 - n));
        }


        #endregion

        #region Utility Methods

        private ulong BytesToUInt64(byte[] bytes, int offset)
        {
            return ((ulong)bytes[offset] << 56) |
                   ((ulong)bytes[offset + 1] << 48) |
                   ((ulong)bytes[offset + 2] << 40) |
                   ((ulong)bytes[offset + 3] << 32) |
                   ((ulong)bytes[offset + 4] << 24) |
                   ((ulong)bytes[offset + 5] << 16) |
                   ((ulong)bytes[offset + 6] << 8) |
                   bytes[offset + 7];
        }

        private ulong BytesToUInt64(byte[] bytes, int offset, int length)
        {
            ulong result = 0;
            for (int i = 0; i < length; i++)
            {
                result |= (ulong)bytes[offset + i] << (56 - 8 * i);
            }
            result |= 0x80UL << (56 - 8 * length);
            return result;
        }

        private void UInt64ToBytes(ulong value, byte[] bytes, int offset)
        {
            bytes[offset] = (byte)(value >> 56);
            bytes[offset + 1] = (byte)(value >> 48);
            bytes[offset + 2] = (byte)(value >> 40);
            bytes[offset + 3] = (byte)(value >> 32);
            bytes[offset + 4] = (byte)(value >> 24);
            bytes[offset + 5] = (byte)(value >> 16);
            bytes[offset + 6] = (byte)(value >> 8);
            bytes[offset + 7] = (byte)value;
        }

        private void UInt64ToBytes(ulong value, byte[] bytes, int offset, int length)
        {
            for (int i = 0; i < length; i++)
            {
                bytes[offset + i] = (byte)(value >> (56 - 8 * i));
            }
        }

        private bool ConstantTimeCompare(byte[] a, byte[] b)
        {
            if (a.Length != b.Length) return false;

            int result = 0;
            for (int i = 0; i < a.Length; i++)
            {
                result |= a[i] ^ b[i];
            }
            return result == 0;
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