import React, { useState, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Upload,
  Image as ImageIcon,
  Trash2,
  Lock,
  Eye,
  EyeOff,
  CheckCircle2,
  AlertCircle,
  Download,
  RefreshCw,
  ArrowRight,
  ShieldAlert,
  Sparkles,
  Copy,
  Check,
  AlertTriangle,
  Shuffle,
} from 'lucide-react';
import {
  encryptImage,
  scrambleImageToPNG,
  encryptPixelShuffleEVC,
  getPasswordStrength,
  generateSecurePassword,
  formatBytes,
  type AESKeySize,
  type EncryptionMethod,
  type EncryptionResult,
  type PixelShufflePNGResult,
} from '../utils/crypto.ts';

import {
  fileToImageData,
} from '../utils/pixelShuffle.ts';

interface ImageDetails {
  file: File;
  previewUrl: string;
  width: number;
  height: number;
  imageData?: ImageData;
}

export const EncryptPage: React.FC = () => {
  const navigate = useNavigate();

  // Method Selection
  const [selectedMethod, setSelectedMethod] = useState<EncryptionMethod>('standard');

  // AES Key size (Symmetric Encryption)
  const [aesKeySize, setAesKeySize] = useState<AESKeySize>(256);

  // Image State
  const [imageDetails, setImageDetails] = useState<ImageDetails | null>(null);

  // Symmetric Password State
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);

  // Password Generator State
  const [isPasswordGenerated, setIsPasswordGenerated] = useState(false);
  const [hasCopiedPassword, setHasCopiedPassword] = useState(false);
  const [copySuccess, setCopySuccess] = useState(false);
  const [showGeneratedPassword, setShowGeneratedPassword] = useState(true);
  const [showUncopiedWarningModal, setShowUncopiedWarningModal] = useState(false);

  // Pixel Shuffle State
  const [isShuffling, setIsShuffling] = useState(false);
  const [shuffleResult, setShuffleResult] = useState<PixelShufflePNGResult | null>(null);

  // Status & Progress
  const [isEncrypting, setIsEncrypting] = useState(false);
  const [progressStatus, setProgressStatus] = useState('');
  const [encryptionResult, setEncryptionResult] = useState<EncryptionResult | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement>(null);

  const MAX_FILE_SIZE = 20 * 1024 * 1024; // 20 MB

  // Password Strength
  const strength = getPasswordStrength(password);

  // Validation
  const isSymmetricValid = password.length >= 8 && password === confirmPassword;
  const getPasswordError = (): string | null => {
    if (!password) return null;
    if (password.length < 8) return 'Password must be at least 8 characters long.';
    if (selectedMethod === 'standard' && confirmPassword && password !== confirmPassword) {
      return 'Passwords do not match.';
    }
    return null;
  };
  const passwordError = getPasswordError();

  // Password Generator Handler
  const handleGeneratePassword = () => {
    const newPassword = generateSecurePassword(24);
    setPassword(newPassword);
    setConfirmPassword(newPassword);
    setIsPasswordGenerated(true);
    setHasCopiedPassword(false);
    setCopySuccess(false);
    setShowGeneratedPassword(true);
    setShowPassword(true);
    setShowConfirmPassword(true);
    setErrorMessage(null);
  };

  const handleCopyPassword = async () => {
    if (!password) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(password);
      } else {
        const textArea = document.createElement('textarea');
        textArea.value = password;
        document.body.appendChild(textArea);
        textArea.select();
        document.execCommand('copy');
        document.body.removeChild(textArea);
      }
      setHasCopiedPassword(true);
      setCopySuccess(true);
      setTimeout(() => setCopySuccess(false), 2500);
    } catch (err) {
      console.error('Failed to copy password:', err);
    }
  };

  const handleSwitchToManual = () => {
    setIsPasswordGenerated(false);
    setHasCopiedPassword(false);
    setCopySuccess(false);
    setPassword('');
    setConfirmPassword('');
  };

  // Image Selection Handler
  const handleFileSelect = async (file: File) => {
    setErrorMessage(null);
    setEncryptionResult(null);
    if (shuffleResult?.objectUrl) {
      URL.revokeObjectURL(shuffleResult.objectUrl);
    }
    setShuffleResult(null);

    const validTypes = ['image/jpeg', 'image/jpg', 'image/png', 'image/webp'];
    if (!validTypes.includes(file.type.toLowerCase())) {
      setErrorMessage('Unsupported file format. Please select a JPG, JPEG, PNG, or WEBP image.');
      return;
    }

    if (file.size > MAX_FILE_SIZE) {
      setErrorMessage('File is too large. Please choose an image below 20 MB.');
      return;
    }

    try {
      const objectUrl = URL.createObjectURL(file);
      const { imageData, width, height } = await fileToImageData(file);
      setImageDetails({
        file,
        previewUrl: objectUrl,
        width,
        height,
        imageData,
      });
    } catch {
      setErrorMessage('Failed to decode image data.');
    }
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      handleFileSelect(e.dataTransfer.files[0]);
    }
  };

  const handleRemoveImage = () => {
    if (imageDetails) URL.revokeObjectURL(imageDetails.previewUrl);
    if (shuffleResult?.objectUrl) URL.revokeObjectURL(shuffleResult.objectUrl);
    setImageDetails(null);
    setShuffleResult(null);
    setEncryptionResult(null);
    setErrorMessage(null);
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  // Pixel Shuffle Action (Block-based scrambling with PNG metadata)
  const handleShuffleBlocks = async () => {
    if (!imageDetails?.imageData) {
      setErrorMessage('Please select an image first.');
      return;
    }
    if (!password || password.length < 8) {
      setErrorMessage('Please enter a password of at least 8 characters to scramble the image.');
      return;
    }

    setIsShuffling(true);
    setErrorMessage(null);
    try {
      if (shuffleResult?.objectUrl) URL.revokeObjectURL(shuffleResult.objectUrl);
      const result = await scrambleImageToPNG(
        imageDetails.imageData,
        imageDetails.file.name,
        imageDetails.file.type || 'image/png',
        password
      );
      setShuffleResult(result);
    } catch (err: unknown) {
      console.error(err);
      setErrorMessage('Failed to scramble image blocks.');
    } finally {
      setIsShuffling(false);
    }
  };

  const handleDownloadScrambledPNG = () => {
    if (!shuffleResult) return;
    const a = document.createElement('a');
    a.href = shuffleResult.objectUrl;
    a.download = shuffleResult.fileName;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  };

  const handleCreateProtectedShuffleEVC = async () => {
    if (!imageDetails || !shuffleResult || isEncrypting) return;
    setIsEncrypting(true);
    setErrorMessage(null);
    try {
      const result = await encryptPixelShuffleEVC(
        shuffleResult.blob,
        imageDetails.file.name,
        shuffleResult.width,
        shuffleResult.height,
        shuffleResult.blockSize,
        password,
        aesKeySize,
        (step) => setProgressStatus(step)
      );
      setEncryptionResult(result);
    } catch (err: unknown) {
      console.error(err);
      setErrorMessage(err instanceof Error ? err.message : 'Encryption failed.');
    } finally {
      setIsEncrypting(false);
    }
  };

  // Standard Symmetric AES Encryption execution
  const executeEncryption = async () => {
    if (!imageDetails || !isSymmetricValid || isEncrypting) return;
    setIsEncrypting(true);
    setErrorMessage(null);

    try {
      const result = await encryptImage(
        imageDetails.file,
        password,
        (step) => setProgressStatus(step),
        aesKeySize
      );
      setEncryptionResult(result);
    } catch (err: unknown) {
      console.error(err);
      setErrorMessage(err instanceof Error ? err.message : 'Encryption failed.');
    } finally {
      setIsEncrypting(false);
    }
  };

  const handleEncryptClick = () => {
    if (isPasswordGenerated && !hasCopiedPassword) {
      setShowUncopiedWarningModal(true);
      return;
    }
    executeEncryption();
  };

  const handleDownloadEVC = () => {
    if (!encryptionResult) return;
    const url = URL.createObjectURL(encryptionResult.blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = encryptionResult.evcFileName;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleReset = () => {
    handleRemoveImage();
    setPassword('');
    setConfirmPassword('');
    setIsPasswordGenerated(false);
    setHasCopiedPassword(false);
    setCopySuccess(false);
    setEncryptionResult(null);
  };

  return (
    <div className="min-h-[calc(100vh-5rem)] py-10 px-4 sm:px-6 lg:px-8 max-w-5xl mx-auto space-y-10">
      
      {/* Page Header */}
      <div className="text-center space-y-3">
        <h1 className="text-3xl sm:text-4xl font-extrabold text-white tracking-tight">
          Encrypt <span className="bg-gradient-to-r from-blue-400 to-purple-400 bg-clip-text text-transparent">Image</span>
        </h1>
        <p className="text-slate-400 max-w-xl mx-auto text-sm sm:text-base">
          Client-side visual security supporting Standard AES-GCM Encryption and Pixel Shuffle Mode.
        </p>
      </div>

      {/* Global Error Banner */}
      {errorMessage && (
        <div className="p-4 rounded-2xl bg-rose-950/60 border border-rose-500/40 text-rose-300 flex items-center space-x-3 text-sm animate-fadeIn">
          <ShieldAlert className="w-5 h-5 text-rose-400 flex-shrink-0" />
          <span>{errorMessage}</span>
        </div>
      )}

      {/* METHOD SELECTION CARDS */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <button
          type="button"
          onClick={() => {
            setSelectedMethod('standard');
            setErrorMessage(null);
          }}
          className={`p-5 rounded-2xl border text-left transition-all ${
            selectedMethod === 'standard'
              ? 'bg-blue-950/40 border-blue-500/60 shadow-lg shadow-blue-950/30 ring-1 ring-blue-500'
              : 'glass-card border-slate-800 hover:border-slate-700'
          }`}
        >
          <div className="flex items-center space-x-3">
            <div className={`w-10 h-10 rounded-xl flex items-center justify-center ${
              selectedMethod === 'standard' ? 'bg-blue-600 text-white' : 'bg-slate-900 text-slate-400'
            }`}>
              <Lock className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center space-x-2">
                <h3 className="font-bold text-white text-base">Standard Image Encryption</h3>
                <span className="text-[10px] px-2 py-0.5 rounded-full bg-blue-900/60 text-blue-300 font-semibold">
                  Default
                </span>
              </div>
              <p className="text-xs text-slate-400 mt-0.5">
                Symmetric AES-GCM authenticated encryption (128-bit, 192-bit, 256-bit).
              </p>
            </div>
          </div>
        </button>

        <button
          type="button"
          onClick={() => {
            setSelectedMethod('pixel-shuffle');
            setErrorMessage(null);
          }}
          className={`p-5 rounded-2xl border text-left transition-all ${
            selectedMethod === 'pixel-shuffle'
              ? 'bg-purple-950/40 border-purple-500/60 shadow-lg shadow-purple-950/30 ring-1 ring-purple-500'
              : 'glass-card border-slate-800 hover:border-slate-700'
          }`}
        >
          <div className="flex items-center space-x-3">
            <div className={`w-10 h-10 rounded-xl flex items-center justify-center ${
              selectedMethod === 'pixel-shuffle' ? 'bg-purple-600 text-white' : 'bg-slate-900 text-slate-400'
            }`}>
              <Shuffle className="w-5 h-5" />
            </div>
            <div>
              <h3 className="font-bold text-white text-base">Pixel Shuffle Mode</h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Image-to-image block rearrangement scrambled with your password.
              </p>
            </div>
          </div>
        </button>
      </div>

      {!encryptionResult ? (
        <div className="space-y-8">
          
          {/* STEP 01 — IMAGE SELECTION */}
          <section className="glass-card p-6 sm:p-8 rounded-3xl space-y-6">
            <div className="flex items-center space-x-3">
              <div className="w-8 h-8 rounded-lg bg-blue-600/30 text-blue-400 border border-blue-500/40 flex items-center justify-center font-bold text-sm">
                01
              </div>
              <h2 className="text-xl font-bold text-white">Select Image</h2>
            </div>

            {!imageDetails ? (
              <div
                onDrop={handleDrop}
                onDragOver={(e) => e.preventDefault()}
                onClick={() => fileInputRef.current?.click()}
                className="border-2 border-dashed border-blue-500/30 hover:border-blue-400/70 bg-slate-950/40 hover:bg-slate-900/60 rounded-2xl p-10 text-center cursor-pointer transition-all space-y-4 group"
              >
                <input
                  type="file"
                  ref={fileInputRef}
                  onChange={(e) => e.target.files?.[0] && handleFileSelect(e.target.files[0])}
                  accept="image/png, image/jpeg, image/jpg, image/webp"
                  className="hidden"
                />
                <div className="w-16 h-16 mx-auto rounded-2xl bg-blue-600/10 text-blue-400 flex items-center justify-center group-hover:scale-110 transition-transform">
                  <Upload className="w-8 h-8" />
                </div>
                <div>
                  <p className="text-lg font-bold text-white">Drop your image here</p>
                  <p className="text-sm text-slate-400">or <span className="text-blue-400 font-semibold underline">click to browse</span></p>
                </div>
                <p className="text-xs text-slate-500 uppercase tracking-widest">
                  Supported: JPG, JPEG, PNG, WEBP (Max 20 MB)
                </p>
              </div>
            ) : (
              <div className="bg-slate-950/70 rounded-2xl p-4 sm:p-6 border border-slate-800 space-y-4">
                <div className="flex flex-col sm:flex-row items-center gap-6">
                  <div className="relative w-36 h-36 rounded-xl overflow-hidden border border-blue-500/30 bg-slate-900 flex-shrink-0 group">
                    <img
                      src={imageDetails.previewUrl}
                      alt="Selected preview"
                      className="w-full h-full object-cover"
                    />
                  </div>

                  <div className="flex-1 space-y-2 text-center sm:text-left">
                    <div className="flex items-center justify-center sm:justify-start space-x-2">
                      <ImageIcon className="w-4 h-4 text-blue-400" />
                      <h3 className="font-bold text-white truncate max-w-xs">{imageDetails.file.name}</h3>
                    </div>
                    
                    <div className="grid grid-cols-2 gap-2 text-xs text-slate-400 max-w-sm">
                      <div>File Type: <span className="text-slate-200 font-semibold">{imageDetails.file.type || 'Unknown'}</span></div>
                      <div>File Size: <span className="text-slate-200 font-semibold">{formatBytes(imageDetails.file.size)}</span></div>
                      <div>Dimensions: <span className="text-slate-200 font-semibold">{imageDetails.width} × {imageDetails.height} px</span></div>
                      <div>Status: <span className="text-emerald-400 font-semibold">Image loaded</span></div>
                    </div>
                  </div>

                  <button
                    onClick={handleRemoveImage}
                    className="px-4 py-2 rounded-xl bg-rose-950/40 hover:bg-rose-900/60 text-rose-300 border border-rose-800/40 text-xs font-bold flex items-center space-x-2 transition-all"
                  >
                    <Trash2 className="w-4 h-4" />
                    <span>Remove Image</span>
                  </button>
                </div>
              </div>
            )}
          </section>

          {/* STEP 02 — CONFIGURATION & KEYS */}
          {selectedMethod === 'standard' ? (
            /* STANDARD IMAGE ENCRYPTION (SYMMETRIC AES ONLY) */
            <>
              <section className="glass-card p-6 sm:p-8 rounded-3xl space-y-6">
                <div className="flex items-center space-x-3">
                  <div className="w-8 h-8 rounded-lg bg-purple-600/30 text-purple-400 border border-purple-500/40 flex items-center justify-center font-bold text-sm">
                    02
                  </div>
                  <div>
                    <h2 className="text-xl font-bold text-white">Symmetric Encryption (AES-GCM)</h2>
                    <p className="text-xs text-slate-400">Select key length and secure your image with a secret key.</p>
                  </div>
                </div>

                <div className="space-y-6 pt-2">
                  {/* AES Key Size Selection */}
                  <div className="space-y-2">
                    <label className="block text-xs font-bold text-slate-300 uppercase tracking-wider">
                      AES Key Size
                    </label>
                    <div className="grid grid-cols-3 gap-3">
                      {([128, 192, 256] as AESKeySize[]).map((size) => (
                        <button
                          key={size}
                          type="button"
                          onClick={() => setAesKeySize(size)}
                          className={`py-2.5 px-3 rounded-xl border text-xs sm:text-sm font-semibold transition-all ${
                            aesKeySize === size
                              ? 'bg-blue-950/80 border-blue-500 text-blue-300 ring-1 ring-blue-500'
                              : 'bg-slate-900 text-slate-400 border-slate-800 hover:text-white'
                          }`}
                        >
                          AES-{size} {size === 256 && <span className="text-[10px] block text-emerald-400">(Default)</span>}
                        </button>
                      ))}
                    </div>
                  </div>

                  {/* Password Generator Button */}
                  <div className="flex justify-end">
                    <button
                      type="button"
                      onClick={handleGeneratePassword}
                      className="inline-flex items-center space-x-2 px-4 py-2 rounded-xl bg-gradient-to-r from-purple-600 to-indigo-600 hover:from-purple-500 hover:to-indigo-500 text-white text-xs font-bold shadow-lg shadow-purple-900/40"
                    >
                      <Sparkles className="w-3.5 h-3.5 text-purple-200" />
                      <span>Generate Secure Password</span>
                    </button>
                  </div>

                  {/* Generated Password Card */}
                  {isPasswordGenerated && (
                    <div className="p-4 rounded-2xl bg-purple-950/40 border border-purple-500/40 space-y-3">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-bold text-cyan-300 uppercase tracking-wider">
                          Generated 24-char Key
                        </span>
                        <div className="flex items-center space-x-2">
                          <button
                            type="button"
                            onClick={() => setShowGeneratedPassword(!showGeneratedPassword)}
                            className="text-xs text-slate-300 hover:text-white flex items-center space-x-1"
                          >
                            {showGeneratedPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                            <span>{showGeneratedPassword ? 'Hide' : 'Show'}</span>
                          </button>
                          <button
                            type="button"
                            onClick={handleGeneratePassword}
                            className="text-xs text-purple-300 hover:text-purple-200 flex items-center space-x-1"
                          >
                            <RefreshCw className="w-3.5 h-3.5" />
                            <span>Regenerate</span>
                          </button>
                          <button
                            type="button"
                            onClick={handleSwitchToManual}
                            className="text-xs text-slate-400 hover:text-slate-200 underline"
                          >
                            Manual
                          </button>
                        </div>
                      </div>

                      <div className="flex flex-col sm:flex-row gap-2">
                        <div className="flex-1 px-4 py-2.5 rounded-xl bg-slate-950 border border-purple-500/30 font-mono text-sm tracking-wider text-purple-200 break-all select-all">
                          {showGeneratedPassword ? password : '•'.repeat(password.length || 24)}
                        </div>
                        <button
                          type="button"
                          onClick={handleCopyPassword}
                          className={`px-4 py-2.5 rounded-xl font-bold text-xs flex items-center justify-center space-x-1.5 transition-all ${
                            copySuccess ? 'bg-emerald-600 text-white' : 'bg-blue-600 hover:bg-blue-500 text-white'
                          }`}
                        >
                          {copySuccess ? <Check className="w-4 h-4" /> : <Copy className="w-4 h-4" />}
                          <span>{copySuccess ? 'Copied!' : 'Copy'}</span>
                        </button>
                      </div>

                      <p className="text-[11px] text-slate-300">
                        <span className="font-bold text-white">Guidance: </span>
                        Your password is generated securely. Save it safely and share it with the intended receiver through a separate trusted channel. Without the correct password, the encrypted image cannot be recovered.
                      </p>
                    </div>
                  )}

                  {/* Password Inputs */}
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div className="space-y-1.5">
                      <label className="block text-xs font-bold text-slate-300 uppercase tracking-wider">
                        Secret Key
                      </label>
                      <div className="relative">
                        <input
                          type={showPassword ? 'text' : 'password'}
                          value={password}
                          onChange={(e) => {
                            setPassword(e.target.value);
                            setIsPasswordGenerated(false);
                            setHasCopiedPassword(false);
                          }}
                          placeholder="Enter secret passphrase"
                          className="w-full px-4 py-2.5 rounded-xl glass-input pr-10 text-sm font-mono"
                        />
                        <button
                          type="button"
                          onClick={() => setShowPassword(!showPassword)}
                          className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white"
                        >
                          {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                        </button>
                      </div>
                    </div>

                    <div className="space-y-1.5">
                      <label className="block text-xs font-bold text-slate-300 uppercase tracking-wider">
                        Confirm Secret Key
                      </label>
                      <div className="relative">
                        <input
                          type={showConfirmPassword ? 'text' : 'password'}
                          value={confirmPassword}
                          onChange={(e) => {
                            setConfirmPassword(e.target.value);
                            setIsPasswordGenerated(false);
                            setHasCopiedPassword(false);
                          }}
                          placeholder="Re-enter secret passphrase"
                          className="w-full px-4 py-2.5 rounded-xl glass-input pr-10 text-sm font-mono"
                        />
                        <button
                          type="button"
                          onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                          className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white"
                        >
                          {showConfirmPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                        </button>
                      </div>
                    </div>
                  </div>

                  {/* Password Strength & Validation */}
                  {password && (
                    <div className="space-y-2 bg-slate-950/40 p-3.5 rounded-xl border border-slate-800">
                      <div className="flex items-center justify-between text-xs font-semibold">
                        <span className="text-slate-400">Password Strength:</span>
                        <span className={
                          strength.score === 'very-strong' ? 'text-cyan-400 font-extrabold' :
                          strength.score === 'strong' ? 'text-emerald-400 font-bold' :
                          strength.score === 'medium' ? 'text-amber-400 font-bold' : 'text-rose-400 font-bold'
                        }>
                          {strength.label}
                        </span>
                      </div>
                      <div className="w-full h-1.5 rounded-full bg-slate-800 overflow-hidden">
                        <div
                          className={`h-full transition-all duration-300 ${
                            strength.score === 'very-strong' ? 'bg-gradient-to-r from-emerald-400 via-cyan-400 to-indigo-400' :
                            strength.score === 'strong' ? 'bg-emerald-500' :
                            strength.score === 'medium' ? 'bg-amber-500' : 'bg-rose-500'
                          }`}
                          style={{ width: `${strength.percentage}%` }}
                        />
                      </div>
                      {passwordError && (
                        <div className="flex items-center space-x-2 text-rose-400 text-xs font-semibold pt-1">
                          <AlertCircle className="w-4 h-4" />
                          <span>{passwordError}</span>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </section>

              {/* STEP 03 — STANDARD AES ENCRYPT BUTTON */}
              <div className="pt-2">
                <button
                  onClick={handleEncryptClick}
                  disabled={!imageDetails || !isSymmetricValid || isEncrypting}
                  className={`w-full py-4 rounded-2xl font-bold text-lg shadow-xl transition-all flex items-center justify-center space-x-3 ${
                    !imageDetails || !isSymmetricValid || isEncrypting
                      ? 'bg-slate-800/60 text-slate-500 cursor-not-allowed border border-slate-700/40'
                      : 'bg-gradient-to-r from-blue-600 via-indigo-600 to-purple-600 text-white hover:shadow-blue-500/30 hover:scale-[1.01] active:scale-[0.99]'
                  }`}
                >
                  {isEncrypting ? (
                    <>
                      <RefreshCw className="w-6 h-6 animate-spin text-white" />
                      <span>{progressStatus || 'Encrypting Payload...'}</span>
                    </>
                  ) : (
                    <>
                      <Lock className="w-6 h-6" />
                      <span>{`🔒 Encrypt with AES-${aesKeySize}-GCM`}</span>
                    </>
                  )}
                </button>
              </div>
            </>
          ) : (
            /* PIXEL SHUFFLE MODE SECTION */
            <section className="glass-card p-6 sm:p-8 rounded-3xl space-y-6">
              <div className="flex items-center space-x-3">
                <div className="w-8 h-8 rounded-lg bg-purple-600/30 text-purple-400 border border-purple-500/40 flex items-center justify-center font-bold text-sm">
                  02
                </div>
                <div>
                  <h2 className="text-xl font-bold text-white">Pixel Shuffle Mode (Block Scrambling)</h2>
                  <p className="text-xs text-slate-400">
                    Divides your image into blocks and rearranges them with a password-derived permutation.
                  </p>
                </div>
              </div>

              {/* Secret Key Input */}
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <label className="block text-xs font-bold text-slate-300 uppercase tracking-wider">
                    Secret Password
                  </label>
                  <button
                    type="button"
                    onClick={handleGeneratePassword}
                    className="text-xs text-purple-400 hover:underline flex items-center space-x-1"
                  >
                    <Sparkles className="w-3 h-3" />
                    <span>Generate Secure Password</span>
                  </button>
                </div>
                <div className="relative">
                  <input
                    type={showPassword ? 'text' : 'password'}
                    value={password}
                    onChange={(e) => {
                      setPassword(e.target.value);
                      setConfirmPassword(e.target.value);
                      setIsPasswordGenerated(false);
                    }}
                    placeholder="Enter secret password (min 8 characters)"
                    className="w-full px-4 py-2.5 rounded-xl glass-input pr-10 text-sm font-mono"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword(!showPassword)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>

                {password && (
                  <div className="space-y-2 bg-slate-950/40 p-3 rounded-xl border border-slate-800">
                    <div className="flex items-center justify-between text-xs font-semibold">
                      <span className="text-slate-400">Password Strength:</span>
                      <span className={
                        strength.score === 'very-strong' ? 'text-cyan-400 font-extrabold' :
                        strength.score === 'strong' ? 'text-emerald-400 font-bold' :
                        strength.score === 'medium' ? 'text-amber-400 font-bold' : 'text-rose-400 font-bold'
                      }>
                        {strength.label}
                      </span>
                    </div>
                    <div className="w-full h-1.5 rounded-full bg-slate-800 overflow-hidden">
                      <div
                        className={`h-full transition-all duration-300 ${
                          strength.score === 'very-strong' ? 'bg-gradient-to-r from-emerald-400 via-cyan-400 to-indigo-400' :
                          strength.score === 'strong' ? 'bg-emerald-500' :
                          strength.score === 'medium' ? 'bg-amber-500' : 'bg-rose-500'
                        }`}
                        style={{ width: `${strength.percentage}%` }}
                      />
                    </div>
                    {passwordError && (
                      <div className="flex items-center space-x-2 text-rose-400 text-xs font-semibold pt-1">
                        <AlertCircle className="w-4 h-4" />
                        <span>{passwordError}</span>
                      </div>
                    )}
                  </div>
                )}
              </div>

              {/* Trigger Scramble Button */}
              <button
                type="button"
                onClick={handleShuffleBlocks}
                disabled={!imageDetails || password.length < 8 || isShuffling}
                className={`w-full py-4 rounded-2xl font-bold text-base shadow-xl transition-all flex items-center justify-center space-x-2 ${
                  !imageDetails || password.length < 8 || isShuffling
                    ? 'bg-slate-800/60 text-slate-500 cursor-not-allowed border border-slate-700/40'
                    : 'bg-gradient-to-r from-purple-600 to-indigo-600 hover:from-purple-500 hover:to-indigo-500 text-white hover:scale-[1.01]'
                }`}
              >
                <Shuffle className="w-5 h-5" />
                <span>{isShuffling ? 'Rearranging Image Blocks...' : '🔀 Scramble Image Blocks'}</span>
              </button>

              {/* Scrambled vs Original Preview & Download */}
              {shuffleResult && (
                <div className="space-y-5 pt-3 border-t border-slate-800/80 animate-fadeIn">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div className="p-3 rounded-2xl bg-slate-950/70 border border-slate-800 space-y-2 text-center">
                      <span className="text-xs font-bold text-slate-400 uppercase">Original Image</span>
                      <div className="h-56 rounded-xl overflow-hidden bg-slate-900 border border-slate-800 flex items-center justify-center">
                        <img src={imageDetails?.previewUrl} alt="Original" className="h-full object-contain mx-auto" />
                      </div>
                    </div>

                    <div className="p-3 rounded-2xl bg-purple-950/30 border border-purple-500/40 space-y-2 text-center">
                      <span className="text-xs font-bold text-purple-300 uppercase">
                        Scrambled Output ({shuffleResult.blockSize}×{shuffleResult.blockSize}px Blocks)
                      </span>
                      <div className="h-56 rounded-xl overflow-hidden bg-slate-900 border border-purple-900/50 flex items-center justify-center">
                        <img src={shuffleResult.objectUrl} alt="Scrambled blocks" className="h-full object-contain mx-auto" />
                      </div>
                    </div>
                  </div>

                  {/* Primary PNG Download Button */}
                  <button
                    type="button"
                    onClick={handleDownloadScrambledPNG}
                    className="w-full py-4 rounded-2xl bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-500 hover:to-teal-500 text-white font-bold text-lg shadow-xl shadow-emerald-950/50 flex items-center justify-center space-x-3 transition-all hover:scale-[1.01]"
                  >
                    <Download className="w-6 h-6" />
                    <span>⬇ Download Scrambled PNG</span>
                  </button>

                  {/* Secondary Actions: Optional AES-GCM .EVC Protection & Go to Decrypt */}
                  <div className="flex flex-col sm:flex-row gap-3">
                    <button
                      type="button"
                      onClick={handleCreateProtectedShuffleEVC}
                      disabled={isEncrypting}
                      className="flex-1 py-3 px-4 rounded-xl bg-blue-950/60 hover:bg-blue-900/60 text-blue-300 border border-blue-800/40 text-xs sm:text-sm font-semibold flex items-center justify-center space-x-2 transition-all"
                    >
                      <Lock className="w-4 h-4" />
                      <span>{isEncrypting ? (progressStatus || 'Protecting...') : 'Also Download AES-GCM (.EVC)'}</span>
                    </button>

                    <button
                      type="button"
                      onClick={() => navigate('/decrypt')}
                      className="flex-1 py-3 px-4 rounded-xl bg-purple-950/60 hover:bg-purple-900/60 text-purple-300 border border-purple-800/40 text-xs sm:text-sm font-semibold flex items-center justify-center space-x-2 transition-all"
                    >
                      <span>Go to Decrypt</span>
                      <ArrowRight className="w-4 h-4" />
                    </button>
                  </div>
                </div>
              )}

              {/* Transparency & Security Notice */}
              <div className="p-4 rounded-2xl bg-amber-950/30 border border-amber-500/40 text-amber-200 text-xs space-y-1.5">
                <div className="flex items-center space-x-2 font-bold text-amber-300">
                  <AlertTriangle className="w-4 h-4 flex-shrink-0" />
                  <span>Important Security Notice</span>
                </div>
                <p className="leading-relaxed">
                  Pixel rearrangement alone is a visual transformation and NOT secure encryption. 
                  Authenticated metadata is embedded in the PNG for verification and reversal; if full cryptographic confidentiality of the image pixels is required, use the AES-GCM (.EVC) protection option or Standard Image Encryption.
                </p>
              </div>
            </section>
          )}

        </div>
      ) : (
        /* ENCRYPTION SUCCESS CARD */
        <div className="glass-card p-8 rounded-3xl space-y-8 border-emerald-500/30 shadow-emerald-950/20 animate-fadeIn">
          <div className="text-center space-y-3">
            <div className="w-16 h-16 mx-auto rounded-2xl bg-emerald-950 border border-emerald-500/40 text-emerald-400 flex items-center justify-center">
              <CheckCircle2 className="w-10 h-10" />
            </div>
            <h2 className="text-2xl font-bold text-white">✓ Image Encrypted Successfully</h2>
            <p className="text-sm text-slate-400 max-w-md mx-auto">
              Your image has been encapsulated into an authenticated .EVC container.
            </p>
          </div>

          <div className="bg-slate-950/80 p-6 rounded-2xl border border-slate-800 grid grid-cols-1 sm:grid-cols-2 gap-4 text-sm">
            <div>
              <span className="text-slate-500 text-xs block uppercase font-bold">Method</span>
              <span className="text-white font-semibold">
                {selectedMethod === 'pixel-shuffle' ? 'Pixel Shuffle Mode (AES-GCM Protected)' : 'Standard Image Encryption'}
              </span>
            </div>
            <div>
              <span className="text-slate-500 text-xs block uppercase font-bold">Algorithm</span>
              <span className="text-purple-300 font-semibold">
                {selectedMethod === 'pixel-shuffle'
                  ? `Block Shuffle + AES-${aesKeySize}-GCM`
                  : `AES-${aesKeySize}-GCM (Authenticated)`}
              </span>
            </div>
            <div>
              <span className="text-slate-500 text-xs block uppercase font-bold">Encrypted File</span>
              <span className="text-blue-400 font-semibold">{encryptionResult.evcFileName}</span>
            </div>
            <div>
              <span className="text-slate-500 text-xs block uppercase font-bold">Encrypted Size</span>
              <span className="text-white font-semibold">{formatBytes(encryptionResult.encryptedSize)}</span>
            </div>
          </div>

          <div className="space-y-4">
            <button
              onClick={handleDownloadEVC}
              className="w-full py-4 rounded-2xl bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-500 hover:to-teal-500 text-white font-bold text-lg shadow-xl shadow-emerald-950/50 flex items-center justify-center space-x-3 transition-all hover:scale-[1.01]"
            >
              <Download className="w-6 h-6" />
              <span>⬇ Download .EVC File</span>
            </button>

            <div className="flex flex-col sm:flex-row gap-4">
              <button
                onClick={handleReset}
                className="flex-1 py-3 rounded-xl bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-700 font-semibold text-sm flex items-center justify-center space-x-2"
              >
                <RefreshCw className="w-4 h-4" />
                <span>Encrypt Another Image</span>
              </button>

              <button
                onClick={() => navigate('/decrypt')}
                className="flex-1 py-3 rounded-xl bg-purple-950/60 hover:bg-purple-900/60 text-purple-300 border border-purple-800/40 font-semibold text-sm flex items-center justify-center space-x-2"
              >
                <span>Go to Decrypt</span>
                <ArrowRight className="w-4 h-4" />
              </button>
            </div>
          </div>
        </div>
      )}

      {/* UNCOPIED PASSWORD WARNING MODAL */}
      {showUncopiedWarningModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-fadeIn">
          <div className="glass-card border border-amber-500/50 rounded-3xl p-6 sm:p-8 max-w-lg w-full space-y-6 shadow-2xl">
            <div className="flex items-center space-x-3 text-amber-400">
              <AlertTriangle className="w-6 h-6 flex-shrink-0" />
              <h3 className="text-lg font-bold text-white">Save Your Generated Password</h3>
            </div>
            <p className="text-xs sm:text-sm text-slate-300">
              Your password is generated securely. Save it safely and share it with the intended receiver through a separate trusted channel. Without the correct password, the encrypted image cannot be recovered.
            </p>
            <div className="px-4 py-2.5 rounded-xl bg-slate-900 font-mono text-sm text-purple-300 break-all select-all">
              {password}
            </div>
            <div className="flex flex-col sm:flex-row gap-3">
              <button
                type="button"
                onClick={async () => {
                  await handleCopyPassword();
                  setShowUncopiedWarningModal(false);
                  executeEncryption();
                }}
                className="flex-1 py-2.5 rounded-xl bg-emerald-600 text-white font-bold text-xs flex items-center justify-center space-x-1.5"
              >
                <Copy className="w-4 h-4" />
                <span>Copy & Encrypt</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setHasCopiedPassword(true);
                  setShowUncopiedWarningModal(false);
                  executeEncryption();
                }}
                className="py-2.5 px-4 rounded-xl bg-slate-800 text-slate-300 text-xs font-semibold"
              >
                Proceed Without Copying
              </button>
              <button
                type="button"
                onClick={() => setShowUncopiedWarningModal(false)}
                className="py-2.5 px-4 rounded-xl bg-slate-900 text-slate-400 text-xs"
              >
                Cancel
              </button>
            </div>
          </div>
        </div>
      )}

    </div>
  );
};
