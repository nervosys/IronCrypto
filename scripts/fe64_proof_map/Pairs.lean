import Carry

/-! Arithmetic rules used when lifting split registers in listing.py.
Low and high are unsigned projections. Signed shifts use the signed
interpretation of the high word. -/
namespace Fe64

def low64 (a : ℤ) := a % 2^64
def high64 (a : ℤ) := a / 2^64 % 2^64

-- ADD sets CF, which the matching ADC consumes.
theorem pairedAdd (a b : ℤ) :
    low64 (a+b) = low64 (low64 a + low64 b) ∧
    high64 (a+b) = low64 (high64 a + high64 b + (low64 a + low64 b)/2^64) := by
  unfold high64 low64
  omega

-- SHRD/SAR by 62 and the terminal SHLD by 2 extract the same low
-- word of a signed 128-bit carry. AND of its input takes the residue.
theorem pairedShift (a : ℤ) :
    low64 (wide a/R) = low64 (low64 a/R + high64 a*4) ∧
    high64 (wide a/R) = low64 (wrap (high64 a)/R) ∧
    wrap (wide a/R) = wrap (high64 a*4 + low64 a/R) ∧
    wide a%R = low64 a%R := by
  unfold high64 low64 wide wrap R
  omega

-- The high half of 128*k uses a sign fill and SHLD by 7.
theorem pairedTimes128 {k : ℤ} (h : Acc k) :
    low64 (128*k) = low64 (low64 k * 128) ∧
    high64 (128*k) = low64 ((if k < 0 then -1 else 0)*128 + low64 k / 2^57) := by
  unfold Acc R at h
  unfold low64 high64
  split <;> omega

-- Unpacking uses two additions of B followed by SAR by 21.
-- Fits ensures that neither signed addition wraps. Clearing 21 bits
-- and subtracting the unrounded value returns the negated first field.
theorem unpackWord {x u v : ℤ} (h : Fits x u v) :
    let a := pack x u v
    let b := wrap (a+B)/2^21
    wrap a = a ∧ wrap (a+B) = a+B ∧ wrap (b+B) = b+B ∧
    wrap ((b+B) - (b+B)%2^21 - b) = -u ∧ wrap (b+B)/2^21 = v := by
  have step : wrap (pack x u v+B) = pack x u v+B := by
    unfold Fits Diamond B at h
    unfold wrap pack B
    omega
  have first : (pack x u v+B)/2^21 = u + 2^21*v := by
    unfold Fits Diamond B at h
    unfold pack B
    omega
  have second : wrap (u + 2^21*v+B) = u + 2^21*v+B := by
    unfold Fits Diamond B at h
    unfold wrap B
    omega
  simp only [step,first,second,true_and]
  clear first step second
  unfold Fits Diamond B at h
  simp only [wrap,pack,B]
  omega

theorem logicalLow (a : ℤ) :
    low64 a / B % B = wrap a / B % B ∧ (low64 a % 2^32) % B = a%B := by
  unfold wrap low64 B
  omega

-- Matrix products may use wrapping operations internally. The row
-- bound suffices for their final signed interpretation by IMUL.
theorem matrixWord {u v : ℤ} (h : Diamond R u v) :
    wrap u = u ∧ wrap v = v := by
  unfold Diamond R at h
  unfold wrap
  omega

end Fe64
