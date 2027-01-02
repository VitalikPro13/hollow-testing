// GENERATED CODE - DO NOT MODIFY BY HAND
// coverage:ignore-file
// ignore_for_file: type=lint, type=warning, deprecated_member_use, deprecated_member_use_from_same_package
// ignore_for_file: unused_element, deprecated_member_use, deprecated_member_use_from_same_package, use_function_type_syntax_for_parameters, unnecessary_const, avoid_init_to_null, invalid_override_different_default_values_named, prefer_expression_function_bodies, annotate_overrides, invalid_annotation_target, unnecessary_question_mark

part of 'removals.dart';

// **************************************************************************
// FreezedGenerator
// **************************************************************************

// GENERATED CODE - DO NOT MODIFY BY HAND
// dart format off
T _$identity<T>(T value) => value;
/// @nodoc
mixin _$RemovalAct {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is RemovalAct);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'RemovalAct()';
}


}

/// @nodoc
class $RemovalActCopyWith<$Res>  {
$RemovalActCopyWith(RemovalAct _, $Res Function(RemovalAct) __);
}


/// Adds pattern-matching-related methods to [RemovalAct].
extension RemovalActPatterns on RemovalAct {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( RemovalAct_Remove value)?  remove,TResult Function( RemovalAct_RemovePerson value)?  removePerson,TResult Function( RemovalAct_EraseText value)?  eraseText,TResult Function( RemovalAct_ResetProfile value)?  resetProfile,TResult Function( RemovalAct_AllowProfile value)?  allowProfile,TResult Function( RemovalAct_PutBack value)?  putBack,TResult Function( RemovalAct_Confirm value)?  confirm,TResult Function( RemovalAct_End value)?  end,TResult Function( RemovalAct_Unreadable value)?  unreadable,required TResult orElse(),}){
final _that = this;
switch (_that) {
case RemovalAct_Remove() when remove != null:
return remove(_that);case RemovalAct_RemovePerson() when removePerson != null:
return removePerson(_that);case RemovalAct_EraseText() when eraseText != null:
return eraseText(_that);case RemovalAct_ResetProfile() when resetProfile != null:
return resetProfile(_that);case RemovalAct_AllowProfile() when allowProfile != null:
return allowProfile(_that);case RemovalAct_PutBack() when putBack != null:
return putBack(_that);case RemovalAct_Confirm() when confirm != null:
return confirm(_that);case RemovalAct_End() when end != null:
return end(_that);case RemovalAct_Unreadable() when unreadable != null:
return unreadable(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( RemovalAct_Remove value)  remove,required TResult Function( RemovalAct_RemovePerson value)  removePerson,required TResult Function( RemovalAct_EraseText value)  eraseText,required TResult Function( RemovalAct_ResetProfile value)  resetProfile,required TResult Function( RemovalAct_AllowProfile value)  allowProfile,required TResult Function( RemovalAct_PutBack value)  putBack,required TResult Function( RemovalAct_Confirm value)  confirm,required TResult Function( RemovalAct_End value)  end,required TResult Function( RemovalAct_Unreadable value)  unreadable,}){
final _that = this;
switch (_that) {
case RemovalAct_Remove():
return remove(_that);case RemovalAct_RemovePerson():
return removePerson(_that);case RemovalAct_EraseText():
return eraseText(_that);case RemovalAct_ResetProfile():
return resetProfile(_that);case RemovalAct_AllowProfile():
return allowProfile(_that);case RemovalAct_PutBack():
return putBack(_that);case RemovalAct_Confirm():
return confirm(_that);case RemovalAct_End():
return end(_that);case RemovalAct_Unreadable():
return unreadable(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( RemovalAct_Remove value)?  remove,TResult? Function( RemovalAct_RemovePerson value)?  removePerson,TResult? Function( RemovalAct_EraseText value)?  eraseText,TResult? Function( RemovalAct_ResetProfile value)?  resetProfile,TResult? Function( RemovalAct_AllowProfile value)?  allowProfile,TResult? Function( RemovalAct_PutBack value)?  putBack,TResult? Function( RemovalAct_Confirm value)?  confirm,TResult? Function( RemovalAct_End value)?  end,TResult? Function( RemovalAct_Unreadable value)?  unreadable,}){
final _that = this;
switch (_that) {
case RemovalAct_Remove() when remove != null:
return remove(_that);case RemovalAct_RemovePerson() when removePerson != null:
return removePerson(_that);case RemovalAct_EraseText() when eraseText != null:
return eraseText(_that);case RemovalAct_ResetProfile() when resetProfile != null:
return resetProfile(_that);case RemovalAct_AllowProfile() when allowProfile != null:
return allowProfile(_that);case RemovalAct_PutBack() when putBack != null:
return putBack(_that);case RemovalAct_Confirm() when confirm != null:
return confirm(_that);case RemovalAct_End() when end != null:
return end(_that);case RemovalAct_Unreadable() when unreadable != null:
return unreadable(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String channelId,  String author,  int posts)?  remove,TResult Function( String person,  PlatformInt64 fromMs,  PlatformInt64 throughMs,  int seen)?  removePerson,TResult Function( String author,  int posts)?  eraseText,TResult Function( String person,  int parts,  bool keepOff)?  resetProfile,TResult Function( String person,  int parts)?  allowProfile,TResult Function( String entryId,  int posts)?  putBack,TResult Function()?  confirm,TResult Function( String person)?  end,TResult Function()?  unreadable,required TResult orElse(),}) {final _that = this;
switch (_that) {
case RemovalAct_Remove() when remove != null:
return remove(_that.channelId,_that.author,_that.posts);case RemovalAct_RemovePerson() when removePerson != null:
return removePerson(_that.person,_that.fromMs,_that.throughMs,_that.seen);case RemovalAct_EraseText() when eraseText != null:
return eraseText(_that.author,_that.posts);case RemovalAct_ResetProfile() when resetProfile != null:
return resetProfile(_that.person,_that.parts,_that.keepOff);case RemovalAct_AllowProfile() when allowProfile != null:
return allowProfile(_that.person,_that.parts);case RemovalAct_PutBack() when putBack != null:
return putBack(_that.entryId,_that.posts);case RemovalAct_Confirm() when confirm != null:
return confirm();case RemovalAct_End() when end != null:
return end(_that.person);case RemovalAct_Unreadable() when unreadable != null:
return unreadable();case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String channelId,  String author,  int posts)  remove,required TResult Function( String person,  PlatformInt64 fromMs,  PlatformInt64 throughMs,  int seen)  removePerson,required TResult Function( String author,  int posts)  eraseText,required TResult Function( String person,  int parts,  bool keepOff)  resetProfile,required TResult Function( String person,  int parts)  allowProfile,required TResult Function( String entryId,  int posts)  putBack,required TResult Function()  confirm,required TResult Function( String person)  end,required TResult Function()  unreadable,}) {final _that = this;
switch (_that) {
case RemovalAct_Remove():
return remove(_that.channelId,_that.author,_that.posts);case RemovalAct_RemovePerson():
return removePerson(_that.person,_that.fromMs,_that.throughMs,_that.seen);case RemovalAct_EraseText():
return eraseText(_that.author,_that.posts);case RemovalAct_ResetProfile():
return resetProfile(_that.person,_that.parts,_that.keepOff);case RemovalAct_AllowProfile():
return allowProfile(_that.person,_that.parts);case RemovalAct_PutBack():
return putBack(_that.entryId,_that.posts);case RemovalAct_Confirm():
return confirm();case RemovalAct_End():
return end(_that.person);case RemovalAct_Unreadable():
return unreadable();}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String channelId,  String author,  int posts)?  remove,TResult? Function( String person,  PlatformInt64 fromMs,  PlatformInt64 throughMs,  int seen)?  removePerson,TResult? Function( String author,  int posts)?  eraseText,TResult? Function( String person,  int parts,  bool keepOff)?  resetProfile,TResult? Function( String person,  int parts)?  allowProfile,TResult? Function( String entryId,  int posts)?  putBack,TResult? Function()?  confirm,TResult? Function( String person)?  end,TResult? Function()?  unreadable,}) {final _that = this;
switch (_that) {
case RemovalAct_Remove() when remove != null:
return remove(_that.channelId,_that.author,_that.posts);case RemovalAct_RemovePerson() when removePerson != null:
return removePerson(_that.person,_that.fromMs,_that.throughMs,_that.seen);case RemovalAct_EraseText() when eraseText != null:
return eraseText(_that.author,_that.posts);case RemovalAct_ResetProfile() when resetProfile != null:
return resetProfile(_that.person,_that.parts,_that.keepOff);case RemovalAct_AllowProfile() when allowProfile != null:
return allowProfile(_that.person,_that.parts);case RemovalAct_PutBack() when putBack != null:
return putBack(_that.entryId,_that.posts);case RemovalAct_Confirm() when confirm != null:
return confirm();case RemovalAct_End() when end != null:
return end(_that.person);case RemovalAct_Unreadable() when unreadable != null:
return unreadable();case _:
  return null;

}
}

}

/// @nodoc


class RemovalAct_Remove extends RemovalAct {
  const RemovalAct_Remove({required this.channelId, required this.author, required this.posts}): super._();
  

 final  String channelId;
 final  String author;
 final  int posts;

/// Create a copy of RemovalAct
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$RemovalAct_RemoveCopyWith<RemovalAct_Remove> get copyWith => _$RemovalAct_RemoveCopyWithImpl<RemovalAct_Remove>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is RemovalAct_Remove&&(identical(other.channelId, channelId) || other.channelId == channelId)&&(identical(other.author, author) || other.author == author)&&(identical(other.posts, posts) || other.posts == posts));
}


@override
int get hashCode {
    return Object.hash(runtimeType,channelId,author,posts);
}

@override
String toString() {
    return 'RemovalAct.remove(channelId: $channelId, author: $author, posts: $posts)';
}


}

/// @nodoc
abstract mixin class $RemovalAct_RemoveCopyWith<$Res> implements $RemovalActCopyWith<$Res> {
  factory $RemovalAct_RemoveCopyWith(RemovalAct_Remove value, $Res Function(RemovalAct_Remove) _then) = _$RemovalAct_RemoveCopyWithImpl;
@useResult
$Res call({
 String channelId, String author, int posts
});




}
/// @nodoc
class _$RemovalAct_RemoveCopyWithImpl<$Res>
    implements $RemovalAct_RemoveCopyWith<$Res> {
  _$RemovalAct_RemoveCopyWithImpl(this._self, this._then);

  final RemovalAct_Remove _self;
  final $Res Function(RemovalAct_Remove) _then;

/// Create a copy of RemovalAct
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? channelId = null,Object? author = null,Object? posts = null,}) {
  return _then(RemovalAct_Remove(
channelId: null == channelId ? _self.channelId : channelId // ignore: cast_nullable_to_non_nullable
as String,author: null == author ? _self.author : author // ignore: cast_nullable_to_non_nullable
as String,posts: null == posts ? _self.posts : posts // ignore: cast_nullable_to_non_nullable
as int,
  ));
}


}

/// @nodoc


class RemovalAct_RemovePerson extends RemovalAct {
  const RemovalAct_RemovePerson({required this.person, required this.fromMs, required this.throughMs, required this.seen}): super._();
  

 final  String person;
 final  PlatformInt64 fromMs;
 final  PlatformInt64 throughMs;
 final  int seen;

/// Create a copy of RemovalAct
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$RemovalAct_RemovePersonCopyWith<RemovalAct_RemovePerson> get copyWith => _$RemovalAct_RemovePersonCopyWithImpl<RemovalAct_RemovePerson>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is RemovalAct_RemovePerson&&(identical(other.person, person) || other.person == person)&&(identical(other.fromMs, fromMs) || other.fromMs == fromMs)&&(identical(other.throughMs, throughMs) || other.throughMs == throughMs)&&(identical(other.seen, seen) || other.seen == seen));
}


@override
int get hashCode {
    return Object.hash(runtimeType,person,fromMs,throughMs,seen);
}

@override
String toString() {
    return 'RemovalAct.removePerson(person: $person, fromMs: $fromMs, throughMs: $throughMs, seen: $seen)';
}


}

/// @nodoc
abstract mixin class $RemovalAct_RemovePersonCopyWith<$Res> implements $RemovalActCopyWith<$Res> {
  factory $RemovalAct_RemovePersonCopyWith(RemovalAct_RemovePerson value, $Res Function(RemovalAct_RemovePerson) _then) = _$RemovalAct_RemovePersonCopyWithImpl;
@useResult
$Res call({
 String person, PlatformInt64 fromMs, PlatformInt64 throughMs, int seen
});




}
/// @nodoc
class _$RemovalAct_RemovePersonCopyWithImpl<$Res>
    implements $RemovalAct_RemovePersonCopyWith<$Res> {
  _$RemovalAct_RemovePersonCopyWithImpl(this._self, this._then);

  final RemovalAct_RemovePerson _self;
  final $Res Function(RemovalAct_RemovePerson) _then;

/// Create a copy of RemovalAct
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? person = null,Object? fromMs = null,Object? throughMs = null,Object? seen = null,}) {
  return _then(RemovalAct_RemovePerson(
person: null == person ? _self.person : person // ignore: cast_nullable_to_non_nullable
as String,fromMs: null == fromMs ? _self.fromMs : fromMs // ignore: cast_nullable_to_non_nullable
as PlatformInt64,throughMs: null == throughMs ? _self.throughMs : throughMs // ignore: cast_nullable_to_non_nullable
as PlatformInt64,seen: null == seen ? _self.seen : seen // ignore: cast_nullable_to_non_nullable
as int,
  ));
}


}

/// @nodoc


class RemovalAct_EraseText extends RemovalAct {
  const RemovalAct_EraseText({required this.author, required this.posts}): super._();
  

 final  String author;
 final  int posts;

/// Create a copy of RemovalAct
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$RemovalAct_EraseTextCopyWith<RemovalAct_EraseText> get copyWith => _$RemovalAct_EraseTextCopyWithImpl<RemovalAct_EraseText>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is RemovalAct_EraseText&&(identical(other.author, author) || other.author == author)&&(identical(other.posts, posts) || other.posts == posts));
}


@override
int get hashCode {
    return Object.hash(runtimeType,author,posts);
}

@override
String toString() {
    return 'RemovalAct.eraseText(author: $author, posts: $posts)';
}


}

/// @nodoc
abstract mixin class $RemovalAct_EraseTextCopyWith<$Res> implements $RemovalActCopyWith<$Res> {
  factory $RemovalAct_EraseTextCopyWith(RemovalAct_EraseText value, $Res Function(RemovalAct_EraseText) _then) = _$RemovalAct_EraseTextCopyWithImpl;
@useResult
$Res call({
 String author, int posts
});




}
/// @nodoc
class _$RemovalAct_EraseTextCopyWithImpl<$Res>
    implements $RemovalAct_EraseTextCopyWith<$Res> {
  _$RemovalAct_EraseTextCopyWithImpl(this._self, this._then);

  final RemovalAct_EraseText _self;
  final $Res Function(RemovalAct_EraseText) _then;

/// Create a copy of RemovalAct
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? author = null,Object? posts = null,}) {
  return _then(RemovalAct_EraseText(
author: null == author ? _self.author : author // ignore: cast_nullable_to_non_nullable
as String,posts: null == posts ? _self.posts : posts // ignore: cast_nullable_to_non_nullable
as int,
  ));
}


}

/// @nodoc


class RemovalAct_ResetProfile extends RemovalAct {
  const RemovalAct_ResetProfile({required this.person, required this.parts, required this.keepOff}): super._();
  

 final  String person;
 final  int parts;
 final  bool keepOff;

/// Create a copy of RemovalAct
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$RemovalAct_ResetProfileCopyWith<RemovalAct_ResetProfile> get copyWith => _$RemovalAct_ResetProfileCopyWithImpl<RemovalAct_ResetProfile>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is RemovalAct_ResetProfile&&(identical(other.person, person) || other.person == person)&&(identical(other.parts, parts) || other.parts == parts)&&(identical(other.keepOff, keepOff) || other.keepOff == keepOff));
}


@override
int get hashCode {
    return Object.hash(runtimeType,person,parts,keepOff);
}

@override
String toString() {
    return 'RemovalAct.resetProfile(person: $person, parts: $parts, keepOff: $keepOff)';
}


}

/// @nodoc
abstract mixin class $RemovalAct_ResetProfileCopyWith<$Res> implements $RemovalActCopyWith<$Res> {
  factory $RemovalAct_ResetProfileCopyWith(RemovalAct_ResetProfile value, $Res Function(RemovalAct_ResetProfile) _then) = _$RemovalAct_ResetProfileCopyWithImpl;
@useResult
$Res call({
 String person, int parts, bool keepOff
});




}
/// @nodoc
class _$RemovalAct_ResetProfileCopyWithImpl<$Res>
    implements $RemovalAct_ResetProfileCopyWith<$Res> {
  _$RemovalAct_ResetProfileCopyWithImpl(this._self, this._then);

  final RemovalAct_ResetProfile _self;
  final $Res Function(RemovalAct_ResetProfile) _then;

/// Create a copy of RemovalAct
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? person = null,Object? parts = null,Object? keepOff = null,}) {
  return _then(RemovalAct_ResetProfile(
person: null == person ? _self.person : person // ignore: cast_nullable_to_non_nullable
as String,parts: null == parts ? _self.parts : parts // ignore: cast_nullable_to_non_nullable
as int,keepOff: null == keepOff ? _self.keepOff : keepOff // ignore: cast_nullable_to_non_nullable
as bool,
  ));
}


}

/// @nodoc


class RemovalAct_AllowProfile extends RemovalAct {
  const RemovalAct_AllowProfile({required this.person, required this.parts}): super._();
  

 final  String person;
 final  int parts;

/// Create a copy of RemovalAct
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$RemovalAct_AllowProfileCopyWith<RemovalAct_AllowProfile> get copyWith => _$RemovalAct_AllowProfileCopyWithImpl<RemovalAct_AllowProfile>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is RemovalAct_AllowProfile&&(identical(other.person, person) || other.person == person)&&(identical(other.parts, parts) || other.parts == parts));
}


@override
int get hashCode {
    return Object.hash(runtimeType,person,parts);
}

@override
String toString() {
    return 'RemovalAct.allowProfile(person: $person, parts: $parts)';
}


}

/// @nodoc
abstract mixin class $RemovalAct_AllowProfileCopyWith<$Res> implements $RemovalActCopyWith<$Res> {
  factory $RemovalAct_AllowProfileCopyWith(RemovalAct_AllowProfile value, $Res Function(RemovalAct_AllowProfile) _then) = _$RemovalAct_AllowProfileCopyWithImpl;
@useResult
$Res call({
 String person, int parts
});




}
/// @nodoc
class _$RemovalAct_AllowProfileCopyWithImpl<$Res>
    implements $RemovalAct_AllowProfileCopyWith<$Res> {
  _$RemovalAct_AllowProfileCopyWithImpl(this._self, this._then);

  final RemovalAct_AllowProfile _self;
  final $Res Function(RemovalAct_AllowProfile) _then;

/// Create a copy of RemovalAct
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? person = null,Object? parts = null,}) {
  return _then(RemovalAct_AllowProfile(
person: null == person ? _self.person : person // ignore: cast_nullable_to_non_nullable
as String,parts: null == parts ? _self.parts : parts // ignore: cast_nullable_to_non_nullable
as int,
  ));
}


}

/// @nodoc


class RemovalAct_PutBack extends RemovalAct {
  const RemovalAct_PutBack({required this.entryId, required this.posts}): super._();
  

 final  String entryId;
 final  int posts;

/// Create a copy of RemovalAct
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$RemovalAct_PutBackCopyWith<RemovalAct_PutBack> get copyWith => _$RemovalAct_PutBackCopyWithImpl<RemovalAct_PutBack>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is RemovalAct_PutBack&&(identical(other.entryId, entryId) || other.entryId == entryId)&&(identical(other.posts, posts) || other.posts == posts));
}


@override
int get hashCode {
    return Object.hash(runtimeType,entryId,posts);
}

@override
String toString() {
    return 'RemovalAct.putBack(entryId: $entryId, posts: $posts)';
}


}

/// @nodoc
abstract mixin class $RemovalAct_PutBackCopyWith<$Res> implements $RemovalActCopyWith<$Res> {
  factory $RemovalAct_PutBackCopyWith(RemovalAct_PutBack value, $Res Function(RemovalAct_PutBack) _then) = _$RemovalAct_PutBackCopyWithImpl;
@useResult
$Res call({
 String entryId, int posts
});




}
/// @nodoc
class _$RemovalAct_PutBackCopyWithImpl<$Res>
    implements $RemovalAct_PutBackCopyWith<$Res> {
  _$RemovalAct_PutBackCopyWithImpl(this._self, this._then);

  final RemovalAct_PutBack _self;
  final $Res Function(RemovalAct_PutBack) _then;

/// Create a copy of RemovalAct
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? entryId = null,Object? posts = null,}) {
  return _then(RemovalAct_PutBack(
entryId: null == entryId ? _self.entryId : entryId // ignore: cast_nullable_to_non_nullable
as String,posts: null == posts ? _self.posts : posts // ignore: cast_nullable_to_non_nullable
as int,
  ));
}


}

/// @nodoc


class RemovalAct_Confirm extends RemovalAct {
  const RemovalAct_Confirm(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is RemovalAct_Confirm);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'RemovalAct.confirm()';
}


}




/// @nodoc


class RemovalAct_End extends RemovalAct {
  const RemovalAct_End({required this.person}): super._();
  

 final  String person;

/// Create a copy of RemovalAct
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$RemovalAct_EndCopyWith<RemovalAct_End> get copyWith => _$RemovalAct_EndCopyWithImpl<RemovalAct_End>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is RemovalAct_End&&(identical(other.person, person) || other.person == person));
}


@override
int get hashCode {
    return Object.hash(runtimeType,person);
}

@override
String toString() {
    return 'RemovalAct.end(person: $person)';
}


}

/// @nodoc
abstract mixin class $RemovalAct_EndCopyWith<$Res> implements $RemovalActCopyWith<$Res> {
  factory $RemovalAct_EndCopyWith(RemovalAct_End value, $Res Function(RemovalAct_End) _then) = _$RemovalAct_EndCopyWithImpl;
@useResult
$Res call({
 String person
});




}
/// @nodoc
class _$RemovalAct_EndCopyWithImpl<$Res>
    implements $RemovalAct_EndCopyWith<$Res> {
  _$RemovalAct_EndCopyWithImpl(this._self, this._then);

  final RemovalAct_End _self;
  final $Res Function(RemovalAct_End) _then;

/// Create a copy of RemovalAct
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? person = null,}) {
  return _then(RemovalAct_End(
person: null == person ? _self.person : person // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class RemovalAct_Unreadable extends RemovalAct {
  const RemovalAct_Unreadable(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is RemovalAct_Unreadable);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'RemovalAct.unreadable()';
}


}




/// @nodoc
mixin _$RemovedWords {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is RemovedWords);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'RemovedWords()';
}


}

/// @nodoc
class $RemovedWordsCopyWith<$Res>  {
$RemovedWordsCopyWith(RemovedWords _, $Res Function(RemovedWords) __);
}


/// Adds pattern-matching-related methods to [RemovedWords].
extension RemovedWordsPatterns on RemovedWords {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( RemovedWords_Here value)?  here,TResult Function( RemovedWords_ErasedByOwner value)?  erasedByOwner,TResult Function( RemovedWords_JoinedLater value)?  joinedLater,TResult Function( RemovedWords_NotHereYet value)?  notHereYet,required TResult orElse(),}){
final _that = this;
switch (_that) {
case RemovedWords_Here() when here != null:
return here(_that);case RemovedWords_ErasedByOwner() when erasedByOwner != null:
return erasedByOwner(_that);case RemovedWords_JoinedLater() when joinedLater != null:
return joinedLater(_that);case RemovedWords_NotHereYet() when notHereYet != null:
return notHereYet(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( RemovedWords_Here value)  here,required TResult Function( RemovedWords_ErasedByOwner value)  erasedByOwner,required TResult Function( RemovedWords_JoinedLater value)  joinedLater,required TResult Function( RemovedWords_NotHereYet value)  notHereYet,}){
final _that = this;
switch (_that) {
case RemovedWords_Here():
return here(_that);case RemovedWords_ErasedByOwner():
return erasedByOwner(_that);case RemovedWords_JoinedLater():
return joinedLater(_that);case RemovedWords_NotHereYet():
return notHereYet(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( RemovedWords_Here value)?  here,TResult? Function( RemovedWords_ErasedByOwner value)?  erasedByOwner,TResult? Function( RemovedWords_JoinedLater value)?  joinedLater,TResult? Function( RemovedWords_NotHereYet value)?  notHereYet,}){
final _that = this;
switch (_that) {
case RemovedWords_Here() when here != null:
return here(_that);case RemovedWords_ErasedByOwner() when erasedByOwner != null:
return erasedByOwner(_that);case RemovedWords_JoinedLater() when joinedLater != null:
return joinedLater(_that);case RemovedWords_NotHereYet() when notHereYet != null:
return notHereYet(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String text)?  here,TResult Function( PlatformInt64 atMs)?  erasedByOwner,TResult Function()?  joinedLater,TResult Function()?  notHereYet,required TResult orElse(),}) {final _that = this;
switch (_that) {
case RemovedWords_Here() when here != null:
return here(_that.text);case RemovedWords_ErasedByOwner() when erasedByOwner != null:
return erasedByOwner(_that.atMs);case RemovedWords_JoinedLater() when joinedLater != null:
return joinedLater();case RemovedWords_NotHereYet() when notHereYet != null:
return notHereYet();case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String text)  here,required TResult Function( PlatformInt64 atMs)  erasedByOwner,required TResult Function()  joinedLater,required TResult Function()  notHereYet,}) {final _that = this;
switch (_that) {
case RemovedWords_Here():
return here(_that.text);case RemovedWords_ErasedByOwner():
return erasedByOwner(_that.atMs);case RemovedWords_JoinedLater():
return joinedLater();case RemovedWords_NotHereYet():
return notHereYet();}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String text)?  here,TResult? Function( PlatformInt64 atMs)?  erasedByOwner,TResult? Function()?  joinedLater,TResult? Function()?  notHereYet,}) {final _that = this;
switch (_that) {
case RemovedWords_Here() when here != null:
return here(_that.text);case RemovedWords_ErasedByOwner() when erasedByOwner != null:
return erasedByOwner(_that.atMs);case RemovedWords_JoinedLater() when joinedLater != null:
return joinedLater();case RemovedWords_NotHereYet() when notHereYet != null:
return notHereYet();case _:
  return null;

}
}

}

/// @nodoc


class RemovedWords_Here extends RemovedWords {
  const RemovedWords_Here({required this.text}): super._();
  

 final  String text;

/// Create a copy of RemovedWords
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$RemovedWords_HereCopyWith<RemovedWords_Here> get copyWith => _$RemovedWords_HereCopyWithImpl<RemovedWords_Here>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is RemovedWords_Here&&(identical(other.text, text) || other.text == text));
}


@override
int get hashCode {
    return Object.hash(runtimeType,text);
}

@override
String toString() {
    return 'RemovedWords.here(text: $text)';
}


}

/// @nodoc
abstract mixin class $RemovedWords_HereCopyWith<$Res> implements $RemovedWordsCopyWith<$Res> {
  factory $RemovedWords_HereCopyWith(RemovedWords_Here value, $Res Function(RemovedWords_Here) _then) = _$RemovedWords_HereCopyWithImpl;
@useResult
$Res call({
 String text
});




}
/// @nodoc
class _$RemovedWords_HereCopyWithImpl<$Res>
    implements $RemovedWords_HereCopyWith<$Res> {
  _$RemovedWords_HereCopyWithImpl(this._self, this._then);

  final RemovedWords_Here _self;
  final $Res Function(RemovedWords_Here) _then;

/// Create a copy of RemovedWords
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? text = null,}) {
  return _then(RemovedWords_Here(
text: null == text ? _self.text : text // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class RemovedWords_ErasedByOwner extends RemovedWords {
  const RemovedWords_ErasedByOwner({required this.atMs}): super._();
  

 final  PlatformInt64 atMs;

/// Create a copy of RemovedWords
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$RemovedWords_ErasedByOwnerCopyWith<RemovedWords_ErasedByOwner> get copyWith => _$RemovedWords_ErasedByOwnerCopyWithImpl<RemovedWords_ErasedByOwner>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is RemovedWords_ErasedByOwner&&(identical(other.atMs, atMs) || other.atMs == atMs));
}


@override
int get hashCode {
    return Object.hash(runtimeType,atMs);
}

@override
String toString() {
    return 'RemovedWords.erasedByOwner(atMs: $atMs)';
}


}

/// @nodoc
abstract mixin class $RemovedWords_ErasedByOwnerCopyWith<$Res> implements $RemovedWordsCopyWith<$Res> {
  factory $RemovedWords_ErasedByOwnerCopyWith(RemovedWords_ErasedByOwner value, $Res Function(RemovedWords_ErasedByOwner) _then) = _$RemovedWords_ErasedByOwnerCopyWithImpl;
@useResult
$Res call({
 PlatformInt64 atMs
});




}
/// @nodoc
class _$RemovedWords_ErasedByOwnerCopyWithImpl<$Res>
    implements $RemovedWords_ErasedByOwnerCopyWith<$Res> {
  _$RemovedWords_ErasedByOwnerCopyWithImpl(this._self, this._then);

  final RemovedWords_ErasedByOwner _self;
  final $Res Function(RemovedWords_ErasedByOwner) _then;

/// Create a copy of RemovedWords
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? atMs = null,}) {
  return _then(RemovedWords_ErasedByOwner(
atMs: null == atMs ? _self.atMs : atMs // ignore: cast_nullable_to_non_nullable
as PlatformInt64,
  ));
}


}

/// @nodoc


class RemovedWords_JoinedLater extends RemovedWords {
  const RemovedWords_JoinedLater(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is RemovedWords_JoinedLater);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'RemovedWords.joinedLater()';
}


}




/// @nodoc


class RemovedWords_NotHereYet extends RemovedWords {
  const RemovedWords_NotHereYet(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is RemovedWords_NotHereYet);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'RemovedWords.notHereYet()';
}


}




// dart format on
