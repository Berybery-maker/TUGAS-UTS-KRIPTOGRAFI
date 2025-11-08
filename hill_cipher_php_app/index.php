<?php
require_once 'hill.php';

$mode = $_POST['mode'] ?? '';
$size = intval($_POST['size'] ?? 2);
$key = $_POST['key'] ?? [];
$input = $_POST['input'] ?? '';

$result = null;
$steps = [];
$error = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $mode) {
    try {
        $hc = new HillCipher($size);
        $hc->setKeyMatrixFromFlatArray($key);
        if (!$hc->isInvertible()) throw new Exception('Kunci matrix tidak invertible modulo 26. Pilih kunci lain.');

        if ($mode === 'encrypt') {
            list($result, $steps) = $hc->encryptWithSteps($input);
        } else {
            list($result, $steps) = $hc->decryptWithSteps($input);
        }
    } catch (Exception $ex) {
        $error = $ex->getMessage();
    }
}
?>
<!doctype html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Demo Hill Cipher (PHP + Bootstrap)</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
</head>
<body class="bg-light">
<div class="container py-4">
  <h1 class="mb-3">Demo Hill Cipher — PHP + Bootstrap</h1>

  <form method="post" class="row g-3">
    <div class="col-md-3">
      <label class="form-label">Ukuran matrix (2 atau 3)</label>
      <select name="size" class="form-select" onchange="this.form.submit()">
        <option value="2" <?= $size===2? 'selected': '' ?>>2 x 2</option>
        <option value="3" <?= $size===3? 'selected': '' ?>>3 x 3</option>
      </select>
    </div>

    <div class="col-12">
      <label class="form-label">Kunci matrix (masukkan angka 0-25)</label>
      <div class="row g-2">
        <?php for ($r=0;$r<$size;$r++): ?>
          <?php for ($c=0;$c<$size;$c++): $idx=$r*$size+$c; ?>
            <div class="col-auto">
              <input name="key[]" value="<?= htmlspecialchars($key[$idx] ?? '') ?>" class="form-control" style="width:80px;" placeholder="k<?= $r+1 ?><?= $c+1 ?>">
            </div>
          <?php endfor; ?>
        <?php endfor; ?>
      </div>
      <div class="form-text">Contoh 2x2: 3 3 2 5 (matrix [[3,3],[2,5]])</div>
    </div>

    <div class="col-12">
      <label class="form-label">Teks input (huruf A-Z saja; spasi akan diabaikan)</label>
      <textarea name="input" class="form-control" rows="3"><?= htmlspecialchars($input) ?></textarea>
    </div>

    <div class="col-12">
      <button name="mode" value="encrypt" class="btn btn-primary">Enkripsi</button>
      <button name="mode" value="decrypt" class="btn btn-secondary">Deskripsi</button>
      <a href="?" class="btn btn-link">Reset</a>
      <button type="button" class="btn btn-outline-success" onclick="fillSample()">Isi Contoh</button>
    </div>
  </form>

  <?php if ($error): ?>
    <div class="alert alert-danger mt-3"><?= htmlspecialchars($error) ?></div>
  <?php endif; ?>

  <?php if (!is_null($result)): ?>
    <div class="card mt-3">
      <div class="card-body">
        <h5>Hasil</h5>
        <p><strong><?= htmlspecialchars($result) ?></strong></p>
        <h6>Langkah-langkah</h6>
        <ol>
          <?php foreach ($steps as $s): ?>
            <li><pre style="white-space:pre-wrap;"><?= htmlspecialchars($s) ?></pre></li>
          <?php endforeach; ?>
        </ol>
      </div>
    </div>
  <?php endif; ?>
</div>

<script>
function fillSample(){
  const size = <?= $size ?>;
  if (size === 2){
    document.querySelectorAll('input[name="key[]"]').forEach((el,i)=>{
      [3,3,2,5][i] ? el.value = [3,3,2,5][i] : el.value='';
    });
    document.querySelector('textarea[name="input"]').value = 'HELP';
  } else {
    document.querySelectorAll('input[name="key[]"]').forEach((el,i)=>{
      [6,24,1,13,16,10,20,17,15][i] ? el.value = [6,24,1,13,16,10,20,17,15][i] : el.value='';
    });
    document.querySelector('textarea[name="input"]').value = 'ACT';
  }
}
</script>

</body>
</html>
