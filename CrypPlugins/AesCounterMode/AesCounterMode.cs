using System;
using System.Collections.Generic;
using System.Security.Cryptography;

public class AesCounterMode : SymmetricAlgorithm
{
    private readonly ulong _nonce;
    private readonly ulong _counter;
    private readonly Aes _aes;

    public AesCounterMode(byte[] nonce, ulong counter)
        : this(ConvertNonce(nonce), counter)
    {
    }

    public AesCounterMode(ulong nonce, ulong counter)
    {
        _aes = Aes.Create(); // 使用 Aes.Create() 取代 AesManaged
        _aes.Mode = CipherMode.ECB;
        _aes.Padding = PaddingMode.None;
        _nonce = nonce;
        _counter = counter;
    }

    private static ulong ConvertNonce(byte[] nonce)
    {
        if (nonce == null) throw new ArgumentNullException(nameof(nonce));
        if (nonce.Length < sizeof(ulong)) throw new ArgumentException($"{nameof(nonce)} must have at least {sizeof(ulong)} bytes");

        return BitConverter.ToUInt64(nonce, 0);
    }

    public override ICryptoTransform CreateEncryptor(byte[] rgbKey, byte[]? ignoredParameter)
    {
        return new CounterModeCryptoTransform(_aes, rgbKey, _nonce, _counter);
    }

    public override ICryptoTransform CreateDecryptor(byte[] rgbKey, byte[]? ignoredParameter)
    {
        return new CounterModeCryptoTransform(_aes, rgbKey, _nonce, _counter);
    }

    public override void GenerateKey()
    {
        _aes.GenerateKey();
    }

    public override void GenerateIV()
    {
        // IV not needed in Counter Mode
    }
}

public class CounterModeCryptoTransform : ICryptoTransform
{
    private readonly byte[] _nonceAndCounter;
    private readonly ICryptoTransform _counterEncryptor;
    private readonly Queue<byte> _xorMask = new Queue<byte>();
    private readonly SymmetricAlgorithm _symmetricAlgorithm;

    private ulong _counter;

    // 移除 Nullable 特性，將變數聲明為非 Null 型別
    private byte[] _counterModeBlock = new byte[16]; // 提供默認初始值

    public CounterModeCryptoTransform(SymmetricAlgorithm symmetricAlgorithm, byte[] key, ulong nonce, ulong counter)
    {
        if (key == null) throw new ArgumentNullException(nameof(key));

        _symmetricAlgorithm = symmetricAlgorithm ?? throw new ArgumentNullException(nameof(symmetricAlgorithm));
        _counter = counter;
        _nonceAndCounter = new byte[16];
        Buffer.BlockCopy(BitConverter.GetBytes(nonce), 0, _nonceAndCounter, 0, sizeof(ulong));
        Buffer.BlockCopy(BitConverter.GetBytes(counter), 0, _nonceAndCounter, sizeof(ulong), sizeof(ulong));

        var zeroIv = new byte[_symmetricAlgorithm.BlockSize / 8];
        _counterEncryptor = symmetricAlgorithm.CreateEncryptor(key, zeroIv);
    }

    public byte[] TransformFinalBlock(byte[] inputBuffer, int inputOffset, int inputCount)
    {
        var output = new byte[inputCount];
        TransformBlock(inputBuffer, inputOffset, inputCount, output, 0);
        return output;
    }

    public int TransformBlock(byte[] inputBuffer, int inputOffset, int inputCount, byte[] outputBuffer, int outputOffset)
    {
        for (var i = 0; i < inputCount; i++)
        {
            if (NeedMoreXorMaskBytes())
            {
                EncryptCounterThenIncrement();
            }

            var mask = _xorMask.Dequeue();
            outputBuffer[outputOffset + i] = (byte)(inputBuffer[inputOffset + i] ^ mask);
        }

        return inputCount;
    }

    private bool NeedMoreXorMaskBytes()
    {
        return _xorMask.Count == 0;
    }

    private void EncryptCounterThenIncrement()
    {
        _counterEncryptor.TransformBlock(_nonceAndCounter, 0, _nonceAndCounter.Length, _counterModeBlock, 0);
        IncrementCounter();

        foreach (var b in _counterModeBlock)
        {
            _xorMask.Enqueue(b);
        }
    }

    private void IncrementCounter()
    {
        _counter++;
        byte[] counterSpan = new byte[sizeof(ulong)];
        Buffer.BlockCopy(BitConverter.GetBytes(_counter), 0, counterSpan, 0, sizeof(ulong));

    }

    public int InputBlockSize => _symmetricAlgorithm.BlockSize / 8;
    public int OutputBlockSize => _symmetricAlgorithm.BlockSize / 8;
    public bool CanTransformMultipleBlocks => true;
    public bool CanReuseTransform => false;

    public void Dispose()
    {
        _counterEncryptor.Dispose();
    }
}
