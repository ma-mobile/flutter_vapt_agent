import 'dart:convert';
import 'dart:io';

import 'package:analyzer/dart/analysis/utilities.dart';
import 'package:analyzer/dart/ast/ast.dart';
import 'package:analyzer/dart/ast/visitor.dart';

class StorageVisitor extends RecursiveAstVisitor<void> {
  StorageVisitor(this.unit) {
    for (final directive in unit.directives) {
      if (directive is! ImportDirective) continue;
      final uri = directive.uri.stringValue ?? '';
      final prefix = directive.prefix?.name;
      if (prefix == null &&
          const {
            'package:flutter/foundation.dart',
            'package:flutter/material.dart',
            'package:flutter/widgets.dart',
            'package:flutter/cupertino.dart'
          }.contains(uri) &&
          directive.combinators.every((combinator) {
            if (combinator is ShowCombinator) {
              return combinator.shownNames.any((name) => name.name == 'kDebugMode');
            }
            if (combinator is HideCombinator) {
              return combinator.hiddenNames.every((name) => name.name != 'kDebugMode');
            }
            return false;
          })) {
        hasFlutterDebugModeImport = true;
      }
      if (isEncryptedSqliteUri(uri)) {
        if (prefix == null) {
          hasUnprefixedEncryptedSqliteImport = true;
        } else {
          encryptedSqlitePrefixes.add(prefix);
        }
      } else if (isPlainSqliteUri(uri) && prefix == null) {
        hasUnprefixedSqliteImport = true;
      }
    }
  }

  final CompilationUnit unit;
  final declarations = <String, VariableDeclaration>{};
  final secureStorageVariables = <String>{};
  final keyReferences = <String>{};
  final valueReferences = <String>{};
  final encryptedSqlitePrefixes = <String>{};
  final sqliteOpenCalls = <Map<String, Object>>[];
  final debugLogOffsets = <int>[];
  bool hasUnprefixedEncryptedSqliteImport = false;
  bool hasUnprefixedSqliteImport = false;
  bool hasFlutterDebugModeImport = false;
  bool hasDebugModeDeclaration = false;

  @override
  void visitVariableDeclaration(VariableDeclaration node) {
    if (node.name.lexeme == 'kDebugMode') hasDebugModeDeclaration = true;
    declarations[node.name.lexeme] = node;
    final declarationList = node.parent;
    final declaredType = declarationList is VariableDeclarationList
        ? declarationList.type?.toSource()
        : null;
    final initializer = node.initializer?.toSource() ?? '';
    if (declaredType == 'FlutterSecureStorage' ||
        initializer.contains('FlutterSecureStorage(')) {
      secureStorageVariables.add(node.name.lexeme);
    }
    super.visitVariableDeclaration(node);
  }

  @override
  void visitSimpleFormalParameter(SimpleFormalParameter node) {
    if (node.name?.lexeme == 'kDebugMode') hasDebugModeDeclaration = true;
    super.visitSimpleFormalParameter(node);
  }

  @override
  void visitFunctionDeclaration(FunctionDeclaration node) {
    if (node.name.lexeme == 'kDebugMode') hasDebugModeDeclaration = true;
    super.visitFunctionDeclaration(node);
  }

  @override
  void visitMethodDeclaration(MethodDeclaration node) {
    if (node.name.lexeme == 'kDebugMode') hasDebugModeDeclaration = true;
    super.visitMethodDeclaration(node);
  }

  @override
  void visitMethodInvocation(MethodInvocation node) {
    final target = node.target;
    final method = node.methodName.name;
    if (const {'log', 'print', 'debugPrint'}.contains(method) &&
        _isStrictlyDebugOnly(node)) {
      debugLogOffsets.add(node.methodName.offset);
    }
    if (target is SimpleIdentifier &&
        secureStorageVariables.contains(target.name) &&
        const {'write', 'read', 'delete', 'deleteAll', 'containsKey'}.contains(method)) {
      for (final argument in node.argumentList.arguments) {
        if (argument is! NamedExpression) continue;
        final label = argument.name.label.name;
        final expression = argument.expression;
        if (expression is! SimpleIdentifier) continue;
        if (label == 'key') keyReferences.add(expression.name);
        if (label == 'value') valueReferences.add(expression.name);
      }
    }
    if (method == 'openDatabase') {
      _recordSqliteOpen(node, node.argumentList.arguments,
          _isEncryptedSqliteTarget(target, method));
    } else if (method == 'open' &&
        target is SimpleIdentifier &&
        target.name == 'sqlite3') {
      _recordSqliteOpen(node, node.argumentList.arguments, false);
    }
    super.visitMethodInvocation(node);
  }

  @override
  void visitFunctionExpressionInvocation(FunctionExpressionInvocation node) {
    final function = node.function;
    if (function is SimpleIdentifier &&
        const {'log', 'print', 'debugPrint'}.contains(function.name) &&
        _isStrictlyDebugOnly(node)) {
      debugLogOffsets.add(function.offset);
    }
    if (function is SimpleIdentifier && function.name == 'openDatabase') {
      final encrypted = hasUnprefixedEncryptedSqliteImport &&
          !hasUnprefixedSqliteImport &&
          _hasPassword(node.argumentList.arguments);
      _recordSqliteOpen(node, node.argumentList.arguments, encrypted);
    } else if (function is PrefixedIdentifier &&
        function.prefix.name == 'sqlite3' &&
        function.identifier.name == 'open') {
      _recordSqliteOpen(node, node.argumentList.arguments, false);
    }
    super.visitFunctionExpressionInvocation(node);
  }

  bool _isEncryptedSqliteTarget(Expression? target, String method) {
    return method == 'openDatabase' &&
        target is SimpleIdentifier &&
        encryptedSqlitePrefixes.contains(target.name);
  }

  bool _isStrictlyDebugOnly(AstNode node) {
    AstNode child = node;
    AstNode? parent = node.parent;
    while (parent != null) {
      if (parent is FunctionExpression ||
          parent is FunctionDeclaration ||
          parent is MethodDeclaration) {
        return false;
      }
      if (parent is IfStatement) {
        final debugWhenTrue = _isDebugModeCondition(parent.expression);
        if (debugWhenTrue != null) {
          if (identical(parent.thenStatement, child) && debugWhenTrue) {
            return true;
          }
          if (identical(parent.elseStatement, child) && !debugWhenTrue) {
            return true;
          }
        }
      }
      child = parent;
      parent = parent.parent;
    }
    return false;
  }

  bool? _isDebugModeCondition(Expression expression) {
    if (expression is ParenthesizedExpression) {
      return _isDebugModeCondition(expression.expression);
    }
    if (expression is SimpleIdentifier && expression.name == 'kDebugMode') {
      return true;
    }
    if (expression is PrefixExpression && expression.operator.lexeme == '!') {
      final inner = _isDebugModeCondition(expression.operand);
      return inner == null ? null : !inner;
    }
    return null;
  }

  void _recordSqliteOpen(
      AstNode node, List<Expression> arguments, bool encryptedImport) {
    sqliteOpenCalls.add({
      'line': unit.lineInfo.getLocation(node.offset).lineNumber,
      'encrypted': encryptedImport && _hasPassword(arguments),
      'debugOnly': _isDebugOnly(node),
    });
  }

  bool _hasPassword(List<Expression> arguments) {
    for (final argument in arguments) {
      if (argument is! NamedExpression ||
          argument.name.label.name != 'password') {
        continue;
      }
      final expression = argument.expression;
      if (expression is NullLiteral) return false;
      if (expression is SimpleStringLiteral && expression.value.isEmpty) {
        return false;
      }
      return true;
    }
    return false;
  }

  bool _isDebugOnly(AstNode node) {
    AstNode child = node;
    AstNode? parent = node.parent;
    while (parent != null) {
      if (parent is IfStatement) {
        final debugCondition = _conditionIsTrueInDebug(parent.expression);
        if (debugCondition != null) {
          if (identical(parent.thenStatement, child) ||
              _containsNode(parent.thenStatement, child)) {
            return debugCondition;
          }
          if (parent.elseStatement != null &&
              (identical(parent.elseStatement, child) ||
                  _containsNode(parent.elseStatement!, child))) {
            return !debugCondition;
          }
        }
      }
      child = parent;
      parent = parent.parent;
    }
    return false;
  }

  bool _containsNode(AstNode container, AstNode target) {
    AstNode? current = target;
    while (current != null) {
      if (identical(current, container)) return true;
      current = current.parent;
    }
    return false;
  }

  bool? _conditionIsTrueInDebug(Expression expression) {
    if (expression is ParenthesizedExpression) {
      return _conditionIsTrueInDebug(expression.expression);
    }
    if (expression is SimpleIdentifier) {
      if (expression.name == 'kDebugMode') return true;
      if (expression.name == 'kReleaseMode') return false;
    }
    if (expression is PrefixExpression && expression.operator.lexeme == '!') {
      final value = _conditionIsTrueInDebug(expression.operand);
      return value == null ? null : !value;
    }
    if (expression is BinaryExpression &&
        (expression.operator.lexeme == '==' ||
            expression.operator.lexeme == '!=')) {
      final leftValue = _conditionIsTrueInDebug(expression.leftOperand);
      final right = expression.rightOperand;
      if (leftValue != null && right is BooleanLiteral) {
        final equals = expression.operator.lexeme == '==';
        return equals ? leftValue == right.value : leftValue != right.value;
      }
      final rightValue = _conditionIsTrueInDebug(expression.rightOperand);
      final left = expression.leftOperand;
      if (rightValue != null && left is BooleanLiteral) {
        final equals = expression.operator.lexeme == '==';
        return equals ? rightValue == left.value : rightValue != left.value;
      }
    }
    return null;
  }

}

bool isEncryptedSqliteUri(String uri) =>
    RegExp(r'^package:(?:sqflite_sqlcipher|sqflite_cipher|sqflite_cypher)/')
        .hasMatch(uri);

bool isPlainSqliteUri(String uri) =>
    RegExp(r'^package:(?:sqflite|sqlite3|sqflite_common)/').hasMatch(uri);

bool isStorageLabel(String name, String value) {
  final normalizedName = name.toLowerCase().replaceAll(RegExp(r'[^a-z0-9]'), '');
  final normalizedValue = value.toLowerCase().replaceAll(RegExp(r'[^a-z0-9]'), '');
  if (normalizedName == normalizedValue) return true;
  return RegExp(r'^(?:access|refresh|id)?(?:token|secret|key)(?:name|storagekey)?$')
      .hasMatch(normalizedValue);
}

Future<void> main() async {
  final input = jsonDecode(await stdin.transform(utf8.decoder).join()) as List<dynamic>;
  final output = <String, Map<String, Object>>{};

  for (final entry in input) {
    final item = entry as Map<String, dynamic>;
    final file = item['file'] as String;
    final source = item['source'] as String;
    final unit = parseString(content: source, path: file, throwIfDiagnostics: false).unit;
    final visitor = StorageVisitor(unit);
    unit.accept(visitor);

    final ignoredLines = <int>{};
    for (final name in visitor.keyReferences.difference(visitor.valueReferences)) {
      final declaration = visitor.declarations[name];
      final initializer = declaration?.initializer;
      if (declaration == null || initializer is! SimpleStringLiteral) continue;
      if (!isStorageLabel(name, initializer.value)) continue;
      ignoredLines.add(unit.lineInfo.getLocation(declaration.name.offset).lineNumber);
    }
    output[file] = {
      'secureStorageKeyLabelLines': ignoredLines.toList()..sort(),
      'sqliteOpenCalls': visitor.sqliteOpenCalls,
      'debugLogOffsets': visitor.hasFlutterDebugModeImport &&
              !visitor.hasDebugModeDeclaration
          ? visitor.debugLogOffsets
          : <int>[],
    };
  }

  stdout.write(jsonEncode(output));
}
