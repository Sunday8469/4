import { createClient } from '@/lib/supabase/server'
import { NextRequest, NextResponse } from 'next/server'
import bcrypt from 'bcryptjs'
import { cookies } from 'next/headers'

// 登录
export async function POST(request: NextRequest) {
  try {
    const { action, username, password, inviteCode } = await request.json()
    const supabase = await createClient()

    if (action === 'login') {
      // 查找用户
      const { data: user, error } = await supabase
        .from('users')
        .select('*')
        .eq('username', username)
        .single()

      if (error || !user) {
        return NextResponse.json({ error: '用户名或密码错误' }, { status: 401 })
      }

      // 检查是否被封禁
      if (user.is_banned) {
        return NextResponse.json({ error: '该账号已被封禁' }, { status: 403 })
      }

      // 验证密码
      const isValid = await bcrypt.compare(password, user.password_hash)
      if (!isValid) {
        return NextResponse.json({ error: '用户名或密码错误' }, { status: 401 })
      }

      // 创建会话
      const sessionToken = crypto.randomUUID()
      const sessionData = {
        userId: user.id,
        username: user.username,
        role: user.role,
        token: sessionToken,
        expiresAt: Date.now() + 7 * 24 * 60 * 60 * 1000 // 7天
      }

      // 设置 cookie
      const cookieStore = await cookies()
      cookieStore.set('archive_session', JSON.stringify(sessionData), {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'lax',
        maxAge: 7 * 24 * 60 * 60, // 7天
        path: '/'
      })

      return NextResponse.json({
        success: true,
        user: {
          id: user.id,
          username: user.username,
          role: user.role
        }
      })
    }

    if (action === 'register') {
      // 验证注册码
      const { data: codeData, error: codeError } = await supabase
        .from('invite_codes')
        .select('*')
        .eq('code', inviteCode)
        .eq('is_used', false)
        .single()

      if (codeError || !codeData) {
        return NextResponse.json({ error: '注册码无效或已使用' }, { status: 400 })
      }

      // 检查用户名是否已存在
      const { data: existingUser } = await supabase
        .from('users')
        .select('id')
        .eq('username', username)
        .single()

      if (existingUser) {
        return NextResponse.json({ error: '用户名已存在' }, { status: 400 })
      }

      // 哈希密码
      const passwordHash = await bcrypt.hash(password, 10)

      // 创建用户
      const { data: newUser, error } = await supabase
        .from('users')
        .insert({
          username,
          password_hash: passwordHash,
          role: 'member'
        })
        .select()
        .single()

      if (error) {
        return NextResponse.json({ error: '注册失败' }, { status: 500 })
      }

      // 标记注册码已使用
      await supabase
        .from('invite_codes')
        .update({
          is_used: true,
          used_by: newUser.id,
          used_at: new Date().toISOString()
        })
        .eq('id', codeData.id)

      // 创建会话
      const sessionToken = crypto.randomUUID()
      const sessionData = {
        userId: newUser.id,
        username: newUser.username,
        role: newUser.role,
        token: sessionToken,
        expiresAt: Date.now() + 7 * 24 * 60 * 60 * 1000
      }

      const cookieStore = await cookies()
      cookieStore.set('archive_session', JSON.stringify(sessionData), {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'lax',
        maxAge: 7 * 24 * 60 * 60,
        path: '/'
      })

      return NextResponse.json({
        success: true,
        user: {
          id: newUser.id,
          username: newUser.username,
          role: newUser.role
        }
      })
    }

    if (action === 'logout') {
      const cookieStore = await cookies()
      cookieStore.delete('archive_session')
      return NextResponse.json({ success: true })
    }

    if (action === 'verify_admin') {
      // 验证管理员密码
      const { data: setting } = await supabase
        .from('settings')
        .select('value')
        .eq('key', 'admin_password')
        .single()

      // 只支持哈希密码验证
      if (!setting || !setting.value.startsWith('$2')) {
        return NextResponse.json({ error: '系统配置错误' }, { status: 500 })
      }
      
      const isValidAdmin = await bcrypt.compare(password, setting.value)

      if (isValidAdmin) {
        // 获取当前用户会话
        const cookieStore = await cookies()
        const sessionCookie = cookieStore.get('archive_session')
        
        if (sessionCookie) {
          const session = JSON.parse(sessionCookie.value)
          
          // 更新用户角色为管理员
          await supabase
            .from('users')
            .update({ role: 'admin' })
            .eq('id', session.userId)

          // 更新会话
          session.role = 'admin'
          cookieStore.set('archive_session', JSON.stringify(session), {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'lax',
            maxAge: 7 * 24 * 60 * 60,
            path: '/'
          })

          return NextResponse.json({ success: true, role: 'admin' })
        }
      }
      
      return NextResponse.json({ error: '密码错误' }, { status: 401 })
    }

    return NextResponse.json({ error: '无效的操作' }, { status: 400 })
  } catch (error) {
    console.error('Auth error:', error)
    return NextResponse.json({ error: '服务器错误' }, { status: 500 })
  }
}

// 获取当前用户
export async function GET() {
  try {
    const cookieStore = await cookies()
    const sessionCookie = cookieStore.get('archive_session')

    if (!sessionCookie) {
      return NextResponse.json({ user: null })
    }

    const session = JSON.parse(sessionCookie.value)

    // 检查会话是否过期
    if (session.expiresAt < Date.now()) {
      cookieStore.delete('archive_session')
      return NextResponse.json({ user: null })
    }

    // 从数据库获取最新用户信息
    const supabase = await createClient()
    const { data: user } = await supabase
      .from('users')
      .select('id, username, role, is_banned')
      .eq('id', session.userId)
      .single()

    if (!user || user.is_banned) {
      cookieStore.delete('archive_session')
      return NextResponse.json({ user: null })
    }

    return NextResponse.json({
      user: {
        id: user.id,
        username: user.username,
        role: user.role
      }
    })
  } catch (error) {
    console.error('Get user error:', error)
    return NextResponse.json({ user: null })
  }
}
