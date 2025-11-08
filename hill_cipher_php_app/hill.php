<?php
class HillCipher {
    private $n;
    private $K;

    public function __construct($n=2){
        $this->n = $n;
        $this->K = array_fill(0,$n, array_fill(0,$n,0));
    }

    public function setKeyMatrixFromFlatArray($flat){
        $flat2 = array_map(function($v){
            $v = trim($v);
            if ($v === '') throw new Exception('Semua entri kunci harus diisi.');
            if (!is_numeric($v)) throw new Exception('Entri kunci harus angka 0-25.');
            $x = intval($v) % 26;
            if ($x < 0) $x += 26;
            return $x;
        }, array_slice($flat,0,$this->n*$this->n));

        for ($i=0;$i<$this->n;$i++){
            for ($j=0;$j<$this->n;$j++){
                $this->K[$i][$j] = $flat2[$i*$this->n+$j];
            }
        }
    }

    public function isInvertible(){
        $det = $this->determinant($this->K) % 26;
        if ($det < 0) $det += 26;
        return $this->modInverse($det,26) !== null;
    }

    public function encryptWithSteps($plaintext){
        $p = $this->normalizePlaintext($plaintext);
        $blocks = $this->splitBlocks($p);
        $steps = [];
        $cipher = '';
        $steps[] = "Plaintext normalisasi: $p";
        $steps[] = "Split menjadi blok ukuran {$this->n}: " . implode(' | ',$blocks);

        foreach ($blocks as $b){
            $vec = $this->lettersToVector($b);
            $steps[] = "Block '$b' -> v = [" . implode(', ',$vec) . "]";
            $res = $this->mulMatrixVector($this->K,$vec);
            $steps[] = "K * v = [" . implode(', ',$res) . "] (sebelum mod 26)";
            $resMod = array_map(fn($x)=>($x%26+26)%26,$res);
            $steps[] = "Setelah mod 26: [" . implode(', ',$resMod) . "] -> " . $this->vectorToLetters($resMod);
            $cipher .= $this->vectorToLetters($resMod);
        }
        return [$cipher,$steps];
    }

    public function decryptWithSteps($ciphertext){
        $c = $this->normalizePlaintext($ciphertext);
        $blocks = $this->splitBlocks($c);
        $steps = [];
        $plain = '';
        $steps[] = "Ciphertext normalisasi: $c";
        $steps[] = "Split menjadi blok ukuran {$this->n}: " . implode(' | ',$blocks);

        $Kinv = $this->inverseModulo($this->K,26);
        if (!$Kinv) throw new Exception('Kunci tidak invertible, tidak dapat mendeskripsi.');
        $steps[] = "Inverse matrix K (mod 26):\n" . $this->matrixToString($Kinv);

        foreach ($blocks as $b){
            $vec = $this->lettersToVector($b);
            $steps[] = "Block '$b' -> v = [" . implode(', ',$vec) . "]";
            $res = $this->mulMatrixVector($Kinv,$vec);
            $steps[] = "K_inv * v = [" . implode(', ',$res) . "] (sebelum mod 26)";
            $resMod = array_map(fn($x)=>($x%26+26)%26,$res);
            $steps[] = "Setelah mod 26: [" . implode(', ',$resMod) . "] -> " . $this->vectorToLetters($resMod);
            $plain .= $this->vectorToLetters($resMod);
        }
        return [$plain,$steps];
    }

    private function normalizePlaintext($s){
        $s = strtoupper(preg_replace('/[^A-Z]/','',$s));
        $len = strlen($s);
        $pad = ($this->n - ($len % $this->n)) % $this->n;
        if ($pad>0) $s .= str_repeat('X',$pad);
        return $s;
    }

    private function splitBlocks($s){
        return str_split($s,$this->n);
    }

    private function lettersToVector($str){
        return array_map(fn($ch)=>ord($ch)-65,str_split($str));
    }

    private function vectorToLetters($vec){
        return implode('',array_map(fn($x)=>chr(($x%26)+65),$vec));
    }

    private function mulMatrixVector($M,$v){
        $n=$this->n;
        $out=[];
        for($i=0;$i<$n;$i++){
            $sum=0;
            for($j=0;$j<$n;$j++) $sum+=$M[$i][$j]*$v[$j];
            $out[$i]=$sum;
        }
        return $out;
    }

    private function determinant($M){
        if($this->n==2) return $M[0][0]*$M[1][1]-$M[0][1]*$M[1][0];
        if($this->n==3){
            $a=$M[0][0];$b=$M[0][1];$c=$M[0][2];
            $d=$M[1][0];$e=$M[1][1];$f=$M[1][2];
            $g=$M[2][0];$h=$M[2][1];$i=$M[2][2];
            return $a*($e*$i-$f*$h)-$b*($d*$i-$f*$g)+$c*($d*$h-$e*$g);
        }
        throw new Exception('Determinant hanya untuk 2x2 atau 3x3');
    }

    private function modInverse($a,$m){
        $a=($a%$m+$m)%$m;
        if($a==0)return null;
        $t=0;$newt=1;$r=$m;$newr=$a;
        while($newr!=0){
            $q=intdiv($r,$newr);
            [$t,$newt]=[$newt,$t-$q*$newt];
            [$r,$newr]=[$newr,$r-$q*$newr];
        }
        if($r>1)return null;
        if($t<0)$t+=$m;
        return $t;
    }

    private function inverseModulo($M,$mod){
        $det=$this->determinant($M)%$mod;
        if($det<0)$det+=$mod;
        $detInv=$this->modInverse($det,$mod);
        if($detInv===null)return null;

        if($this->n==2){
            $a=$M[0][0];$b=$M[0][1];$c=$M[1][0];$d=$M[1][1];
            $adj=[[ $d,-$b],[-$c,$a]];
            $out=[];
            for($i=0;$i<2;$i++)for($j=0;$j<2;$j++){$val=$adj[$i][$j]*$detInv;$val%=26;if($val<0)$val+=26;$out[$i][$j]=$val;}
            return $out;
        }
        if($this->n==3){
            $a=$M[0][0];$b=$M[0][1];$c=$M[0][2];
            $d=$M[1][0];$e=$M[1][1];$f=$M[1][2];
            $g=$M[2][0];$h=$M[2][1];$i=$M[2][2];
            $cof=[
                [($e*$i-$f*$h),-($b*$i-$c*$h),($b*$f-$c*$e)],
                [-($d*$i-$f*$g),($a*$i-$c*$g),-($a*$f-$c*$d)],
                [($d*$h-$e*$g),-($a*$h-$b*$g),($a*$e-$b*$d)]
            ];
            $adj=[];
            for($r=0;$r<3;$r++)for($c2=0;$c2<3;$c2++)$adj[$r][$c2]=$cof[$c2][$r];
            $out=[];
            for($r=0;$r<3;$r++)for($c2=0;$c2<3;$c2++){$val=$adj[$r][$c2]*$detInv;$val%=$mod;if($val<0)$val+=$mod;$out[$r][$c2]=$val;}
            return $out;
        }
        return null;
    }

    private function matrixToString($M){
        return implode("\n",array_map(fn($r)=>'['.implode(', ',$r).']',$M));
    }
}
