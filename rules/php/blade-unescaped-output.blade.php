<!-- Test cases for berite.php.blade-unescaped-output (opengrep --test). AGPL-3.0, see LICENSE. -->
@extends('layouts.app')

@section('content')
<!-- ruleid: berite.php.blade-unescaped-output -->
<h1>Results for {!! request('q') !!}</h1>
<!-- ruleid: berite.php.blade-unescaped-output -->
<input name="name" value="{!! old('name') !!}">
<!-- ruleid: berite.php.blade-unescaped-output -->
<p>{!! 'Hello ' . $request->input('name') !!}</p>
<!-- ruleid: berite.php.blade-unescaped-output -->
<p>{!! $_GET['msg'] !!}</p>

<!-- ok: berite.php.blade-unescaped-output -->
<h1>Results for {{ request('q') }}</h1>
<!-- ok: berite.php.blade-unescaped-output -->
{!! csrf_field() !!}
<!-- ok: berite.php.blade-unescaped-output -->
<div>{!! $page->html !!}</div>
<!-- ok: berite.php.blade-unescaped-output -->
<p>{!! nl2br(e(old('bio'))) !!}</p>
<!-- ok: berite.php.blade-unescaped-output -->
{!! $posts->links() !!}
@endsection
