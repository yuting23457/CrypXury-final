/*
   Copyright CrypTool 2 Team <ct2contact@cryptool.org>

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
*/
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using CrypTool.Plugins.TLSShared;
using System;
using System.ComponentModel;
using System.Windows.Controls;

namespace CrypTool.Plugins.TLS13Record
{
    [PluginInfo(
        "TLS 1.3 Standard Record",
        "Encrypt or decrypt a TLS 1.3 Application Data record",
        "TLS13Record/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLS13Record : ICrypComponent
    {
        private readonly TLS13RecordSettings settings =
            new TLS13RecordSettings();

        private byte[] inputBytes;
        private byte[] clientApplicationKey;
        private byte[] clientApplicationIv;
        private byte[] serverApplicationKey;
        private byte[] serverApplicationIv;
        private byte[] handshakeTranscriptThroughServerFinished;
        private int negotiatedCipherSuiteCode;
        private bool negotiatedCipherSuiteCodeSupplied;

        private byte[] tlsCiphertextBytes;
        private byte[] applicationDataBytes;
        private byte[] recordContentBytes;
        private int recoveredInnerContentType;
        private byte[] tlsInnerPlaintextBytes;
        private byte[] recordNonce;
        private byte[] authenticationTag;
        private byte[] sequenceNumberBytes;
        private bool authenticationVerified;
        private string recordSummary;

        private ulong sequenceNumber;
        private long inputGeneration;
        private long lastSuccessfulInputGeneration = -1;
        private bool epochConfigurationLocked;
        private TLS13RecordAction lockedAction;
        private TLS13RecordDirection lockedDirection;
        private byte[] lockedApplicationKey;
        private byte[] lockedApplicationIv;

        [PropertyInfo(Direction.InputData,
            "Input Bytes",
            "Application data for Encrypt, or a complete TLSCiphertext record for Decrypt",
            true)]
        public byte[] InputBytes
        {
            get { return inputBytes; }
            set
            {
                inputBytes = value == null ? null : TLSBinary.CopyOrEmpty(value);
                inputGeneration++;
                OnPropertyChanged("InputBytes");
            }
        }

        [PropertyInfo(Direction.InputData,
            "Client Application Key",
            "TLS 1.3 client application write key used for Client -> Server traffic",
            false)]
        public byte[] ClientApplicationKey
        {
            get { return clientApplicationKey; }
            set
            {
                clientApplicationKey =
                    value == null ? null : TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ClientApplicationKey");
            }
        }

        [PropertyInfo(Direction.InputData,
            "Client Application IV",
            "TLS 1.3 client application write IV used for Client -> Server traffic",
            false)]
        public byte[] ClientApplicationIV
        {
            get { return clientApplicationIv; }
            set
            {
                clientApplicationIv =
                    value == null ? null : TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ClientApplicationIV");
            }
        }

        [PropertyInfo(Direction.InputData,
            "Server Application Key",
            "TLS 1.3 server application write key used for Server -> Client traffic",
            false)]
        public byte[] ServerApplicationKey
        {
            get { return serverApplicationKey; }
            set
            {
                serverApplicationKey =
                    value == null ? null : TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ServerApplicationKey");
            }
        }

        [PropertyInfo(Direction.InputData,
            "Server Application IV",
            "TLS 1.3 server application write IV used for Server -> Client traffic",
            false)]
        public byte[] ServerApplicationIV
        {
            get { return serverApplicationIv; }
            set
            {
                serverApplicationIv =
                    value == null ? null : TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ServerApplicationIV");
            }
        }

        [PropertyInfo(Direction.InputData,
            "Handshake Transcript Through Server Finished",
            "Canonical serialized Handshake transcript used to resolve the negotiated cipher suite",
            false)]
        public byte[] HandshakeTranscriptThroughServerFinished
        {
            get { return handshakeTranscriptThroughServerFinished; }
            set
            {
                handshakeTranscriptThroughServerFinished =
                    value == null ? null : TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("HandshakeTranscriptThroughServerFinished");
            }
        }

        [PropertyInfo(Direction.InputData,
            "Negotiated Cipher Suite Code",
            "Negotiated TLS 1.3 cipher-suite codepoint from imported session state",
            false)]
        public int NegotiatedCipherSuiteCode
        {
            get { return negotiatedCipherSuiteCode; }
            set
            {
                negotiatedCipherSuiteCode = value;
                negotiatedCipherSuiteCodeSupplied = true;
                OnPropertyChanged("NegotiatedCipherSuiteCode");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "TLSCiphertext Bytes",
            "Complete TLS 1.3 TLSCiphertext record",
            false)]
        public byte[] TLSCiphertextBytes
        {
            get { return tlsCiphertextBytes; }
            private set
            {
                tlsCiphertextBytes = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("TLSCiphertextBytes");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Application Data Bytes",
            "Application data supplied for encryption or recovered after authenticated decryption",
            false)]
        public byte[] ApplicationDataBytes
        {
            get { return applicationDataBytes; }
            private set
            {
                applicationDataBytes = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ApplicationDataBytes");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Record Content Bytes",
            "Authenticated TLSInnerPlaintext content before the recovered inner content type",
            false)]
        public byte[] RecordContentBytes
        {
            get { return recordContentBytes; }
            private set
            {
                recordContentBytes = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("RecordContentBytes");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Recovered Inner Content Type",
            "Authenticated TLSInnerPlaintext content type: alert (0x15) or application_data (0x17)",
            false)]
        public int RecoveredInnerContentType
        {
            get { return recoveredInnerContentType; }
            private set
            {
                recoveredInnerContentType = value;
                OnPropertyChanged("RecoveredInnerContentType");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "TLSInnerPlaintext Bytes",
            "TLSInnerPlaintext containing content, inner content type, and zero padding",
            false)]
        public byte[] TLSInnerPlaintextBytes
        {
            get { return tlsInnerPlaintextBytes; }
            private set
            {
                tlsInnerPlaintextBytes = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("TLSInnerPlaintextBytes");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Record Nonce",
            "Per-record AES-GCM nonce derived from the application IV and sequence number",
            false)]
        public byte[] RecordNonce
        {
            get { return recordNonce; }
            private set
            {
                recordNonce = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("RecordNonce");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Authentication Tag",
            "16-byte AES-GCM authentication tag carried by TLSCiphertext",
            false)]
        public byte[] AuthenticationTag
        {
            get { return authenticationTag; }
            private set
            {
                authenticationTag = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("AuthenticationTag");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Sequence Number Bytes",
            "Eight-byte unsigned big-endian record sequence number used for this operation",
            false)]
        public byte[] SequenceNumberBytes
        {
            get { return sequenceNumberBytes; }
            private set
            {
                sequenceNumberBytes = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("SequenceNumberBytes");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Authentication Verified",
            "True only after successful AES-GCM encryption or authenticated decryption",
            false)]
        public bool AuthenticationVerified
        {
            get { return authenticationVerified; }
            private set
            {
                authenticationVerified = value;
                OnPropertyChanged("AuthenticationVerified");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Record Summary",
            "Educational summary without secret key material",
            false)]
        public string RecordSummary
        {
            get { return recordSummary; }
            private set
            {
                recordSummary = value ?? "";
                OnPropertyChanged("RecordSummary");
            }
        }

        public ISettings Settings
        {
            get { return settings; }
        }

        public UserControl Presentation
        {
            get { return null; }
        }

        public void Execute()
        {
            ProgressChanged(0, 1);

            byte[] selectedKey;
            byte[] selectedIv;
            SelectDirectionalKeyMaterial(out selectedKey, out selectedIv);

            if (!HasRequiredInputs(selectedKey, selectedIv))
            {
                return;
            }

            try
            {
                // Validate a newly published suite code even when this input
                // publication must not consume the record a second time.
                TLS13RecordBuilder.ResolveCipherSuite(
                    handshakeTranscriptThroughServerFinished,
                    negotiatedCipherSuiteCodeSupplied,
                    negotiatedCipherSuiteCode);

                ValidateEpochConfiguration(
                    settings.Action,
                    settings.Direction,
                    selectedKey,
                    selectedIv);

                // Other input publications must not consume the same record twice.
                if (inputGeneration == lastSuccessfulInputGeneration)
                {
                    return;
                }

                TLS13RecordResult result = TLS13RecordBuilder.Build(
                    settings.Action,
                    settings.Direction,
                    settings.InnerContentType,
                    inputBytes,
                    selectedKey,
                    selectedIv,
                    handshakeTranscriptThroughServerFinished,
                    negotiatedCipherSuiteCodeSupplied,
                    negotiatedCipherSuiteCode,
                    sequenceNumber,
                    settings.PaddingLength);

                ulong nextSequenceNumber = sequenceNumber + 1;

                // Commit record state before output notifications can schedule
                // dependent components or cause another Execute call.
                sequenceNumber = nextSequenceNumber;
                lastSuccessfulInputGeneration = inputGeneration;
                LockEpochConfiguration(
                    settings.Action,
                    settings.Direction,
                    selectedKey,
                    selectedIv);

                TLSCiphertextBytes = result.TLSCiphertextBytes;
                ApplicationDataBytes = result.ApplicationDataBytes;
                RecordContentBytes = result.RecordContentBytes;
                RecoveredInnerContentType =
                    result.RecoveredInnerContentType;
                TLSInnerPlaintextBytes = result.TLSInnerPlaintextBytes;
                RecordNonce = result.RecordNonce;
                AuthenticationTag = result.AuthenticationTag;
                SequenceNumberBytes = result.SequenceNumberBytes;
                AuthenticationVerified = result.AuthenticationVerified;
                RecordSummary = result.RecordSummary;

                ProgressChanged(1, 1);
            }
            catch (Exception ex)
            {
                bool authenticationFailed =
                    settings.Action == TLS13RecordAction.Decrypt &&
                    string.Equals(
                        ex.Message,
                        "TLSCiphertext authentication failed.",
                        StringComparison.Ordinal);
                ResetOutputs();
                RecordSummary =
                    "TLS 1.3 Record operation failed." +
                    Environment.NewLine +
                    "Error: " + ex.Message +
                    Environment.NewLine +
                    (authenticationFailed
                        ? "Authentication result: FAIL" + Environment.NewLine
                        : "") +
                    "No TLS Alert message is generated by this component.";
                GuiLogMessage(
                    "TLS 1.3 Record operation failed: " + ex.Message,
                    NotificationLevel.Error);
                ProgressChanged(1, 1);
            }
        }

        public void Initialize()
        {
            ResetExecutionEpoch();
        }

        public void PreExecution()
        {
            ResetExecutionEpoch();
        }

        public void PostExecution()
        {
        }

        public void Stop()
        {
        }

        public void Dispose()
        {
            Clear(inputBytes);
            Clear(clientApplicationKey);
            Clear(clientApplicationIv);
            Clear(serverApplicationKey);
            Clear(serverApplicationIv);
            Clear(lockedApplicationKey);
            Clear(lockedApplicationIv);
            Clear(tlsCiphertextBytes);
            Clear(applicationDataBytes);
            Clear(recordContentBytes);
            Clear(tlsInnerPlaintextBytes);
            Clear(recordNonce);
            Clear(authenticationTag);
            Clear(sequenceNumberBytes);

            inputBytes = null;
            clientApplicationKey = null;
            clientApplicationIv = null;
            serverApplicationKey = null;
            serverApplicationIv = null;
            handshakeTranscriptThroughServerFinished = null;
            negotiatedCipherSuiteCode = 0;
            negotiatedCipherSuiteCodeSupplied = false;
            tlsCiphertextBytes = null;
            applicationDataBytes = null;
            recordContentBytes = null;
            recoveredInnerContentType = 0;
            tlsInnerPlaintextBytes = null;
            recordNonce = null;
            authenticationTag = null;
            sequenceNumberBytes = null;
            recordSummary = null;
            authenticationVerified = false;
            ResetExecutionEpoch();
        }

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        private bool HasRequiredInputs(byte[] selectedKey, byte[] selectedIv)
        {
            return inputBytes != null &&
                selectedKey != null && selectedKey.Length > 0 &&
                selectedIv != null && selectedIv.Length > 0 &&
                ((handshakeTranscriptThroughServerFinished != null &&
                  handshakeTranscriptThroughServerFinished.Length > 0) ||
                 negotiatedCipherSuiteCodeSupplied);
        }

        private void ResetExecutionEpoch()
        {
            sequenceNumber = 0;
            lastSuccessfulInputGeneration = -1;
            negotiatedCipherSuiteCode = 0;
            negotiatedCipherSuiteCodeSupplied = false;
            epochConfigurationLocked = false;
            lockedAction = default(TLS13RecordAction);
            lockedDirection = default(TLS13RecordDirection);
            Clear(lockedApplicationKey);
            Clear(lockedApplicationIv);
            lockedApplicationKey = null;
            lockedApplicationIv = null;
        }

        private void SelectDirectionalKeyMaterial(
            out byte[] selectedKey,
            out byte[] selectedIv)
        {
            if (settings.Direction == TLS13RecordDirection.ClientToServer)
            {
                selectedKey = clientApplicationKey;
                selectedIv = clientApplicationIv;
                return;
            }

            if (settings.Direction == TLS13RecordDirection.ServerToClient)
            {
                selectedKey = serverApplicationKey;
                selectedIv = serverApplicationIv;
                return;
            }

            selectedKey = null;
            selectedIv = null;
        }

        private void ValidateEpochConfiguration(
            TLS13RecordAction action,
            TLS13RecordDirection direction,
            byte[] selectedKey,
            byte[] selectedIv)
        {
            if (!epochConfigurationLocked)
            {
                return;
            }

            if (action != lockedAction ||
                direction != lockedDirection ||
                !ByteArraysEqual(selectedKey, lockedApplicationKey) ||
                !ByteArraysEqual(selectedIv, lockedApplicationIv))
            {
                throw new InvalidOperationException(
                    "Action, Direction, or selected application key/IV changed " +
                    "during the active TLS 1.3 record epoch. Stop and restart " +
                    "the workspace to begin a new record epoch.");
            }
        }

        private void LockEpochConfiguration(
            TLS13RecordAction action,
            TLS13RecordDirection direction,
            byte[] selectedKey,
            byte[] selectedIv)
        {
            if (epochConfigurationLocked)
            {
                return;
            }

            lockedAction = action;
            lockedDirection = direction;
            lockedApplicationKey = TLSBinary.CopyOrEmpty(selectedKey);
            lockedApplicationIv = TLSBinary.CopyOrEmpty(selectedIv);
            epochConfigurationLocked = true;
        }

        private static bool ByteArraysEqual(byte[] left, byte[] right)
        {
            if (left == null || right == null || left.Length != right.Length)
            {
                return false;
            }

            int difference = 0;
            for (int index = 0; index < left.Length; index++)
            {
                difference |= left[index] ^ right[index];
            }

            return difference == 0;
        }

        private void ResetOutputs()
        {
            TLSCiphertextBytes = new byte[0];
            ApplicationDataBytes = new byte[0];
            RecordContentBytes = new byte[0];
            RecoveredInnerContentType = 0;
            TLSInnerPlaintextBytes = new byte[0];
            RecordNonce = new byte[0];
            AuthenticationTag = new byte[0];
            SequenceNumberBytes = new byte[0];
            AuthenticationVerified = false;
            RecordSummary = "";
        }

        private static void Clear(byte[] value)
        {
            if (value != null)
            {
                Array.Clear(value, 0, value.Length);
            }
        }

        private void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            EventsHelper.GuiLogMessage(
                OnGuiLogNotificationOccured,
                this,
                new GuiLogEventArgs(message, this, logLevel));
        }

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(
                PropertyChanged,
                this,
                new PropertyChangedEventArgs(name));
        }

        private void ProgressChanged(double value, double max)
        {
            EventsHelper.ProgressChanged(
                OnPluginProgressChanged,
                this,
                new PluginProgressEventArgs(value, max));
        }
    }
}
