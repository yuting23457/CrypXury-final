using System;
using System.ComponentModel;
using CrypTool.PluginBase;
using Org.BouncyCastle.Math;
using BcBigInteger = Org.BouncyCastle.Math.BigInteger;

namespace CrypTool.Plugins.ML_DSA_KeyGenerator
{
    public class ML_DSA_KeyGeneratorSettings : ISettings
    {
        #region ISettings 必備事件
        public event PropertyChangedEventHandler PropertyChanged;
        private void OnPropertyChanged(string name) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        public void Initialize() { }
        public void Dispose() { }
        #endregion

        #region ML-DSA 固定參數
        public const int N = 256;
        public const int MU_BYTES = 64;
        public const int RHO2_BYTES = 64;
        public const int RND_BYTES = 64;
        public const int MAX_CTX = 32;
        public const int GAMMA1 = 1 << 17;
        public const int GAMMA2 = 1 << 12;
        public const int BETA = 375;
        public const int OMEGA = 55;

        public static readonly BcBigInteger Q = new BcBigInteger("8380417");
        #endregion

        #region PrivateKey & PublicKey 定義
        public class PrivateKey
        {
            public byte[] rho;
            public byte[] K;
            public byte[] tr;
            public BcBigInteger[] s1;
            public BcBigInteger[] s2;
            public BcBigInteger[] t0;

            public PrivateKey()
            {
                rho = new byte[32];
                K = new byte[32];
                tr = new byte[32];
                s1 = new BcBigInteger[N];
                s2 = new BcBigInteger[N];
                t0 = new BcBigInteger[N];
                for (int i = 0; i < N; i++)
                {
                    s1[i] = BcBigInteger.Zero;
                    s2[i] = BcBigInteger.Zero;
                    t0[i] = BcBigInteger.Zero;
                }
            }
        }

        public class PublicKey
        {
            public BcBigInteger[][] A;

            public PublicKey()
            {
                A = new BcBigInteger[N][];
                for (int i = 0; i < N; i++)
                {
                    A[i] = new BcBigInteger[N];
                    for (int j = 0; j < N; j++)
                        A[i][j] = BcBigInteger.Zero;
                }
            }
        }
        #endregion

        #region Hash / ExpandA Stub
        public static byte[] H_shake256(byte[] data, int outputBytes)
        {
            byte[] outBytes = new byte[outputBytes];
            Array.Copy(data, 0, outBytes, 0, Math.Min(data.Length, outputBytes));
            return outBytes;
        }

        public static BcBigInteger[][] ExpandA(byte[] rho)
        {
            var A = new BcBigInteger[N][];
            for (int i = 0; i < N; i++)
            {
                A[i] = new BcBigInteger[N];
                for (int j = 0; j < N; j++)
                {
                    A[i][j] = new BcBigInteger(((rho[i % rho.Length] + j) % Q.IntValue).ToString());
                }
            }
            return A;
        }
        #endregion
    }
}
